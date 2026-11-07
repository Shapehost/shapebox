# Qualification recovery and historical journal lookup

The current increment implements a prerequisite: authenticated read-only lookup of one exact helper operation ID and a `node-agent smoke-inspect` CLI. Live verification passed in `service-split-4adad537b079` with cleanup and 156 matching source hashes; [report](../reports/m1-journal-inspection-2026-11-07.md). Review and merge remain pending. Lookup does not launch a guest, reset progress, retire a challenge or promote Ready.

## Why lookup is necessary

The current agent preserves its challenge and started marker before invoking smoke. A lost helper reply can leave `Started=true` without a local receipt even after the helper finished cleanup. Once the challenge expires, the automatic path stops before replaying the helper operation. Similarly, losing the control-plane acceptance reply can leave a receipt whose original acceptance exists remotely but is unknown locally. Neither situation permits assuming the runtime is absent or starting replacement work.

Lookup must authenticate the existing Unix peer boundary, accept only the canonical exact operation ID, and read protected durable journal records under the same workspace serialization boundary. It must retrieve historical completed receipts without demanding that current artifacts, preflight observations or host generation still match the historical run. Those differences affect present qualification, not whether old evidence exists. Return the original receipt unchanged; it cannot become fresh evidence through lookup.

Unknown operations return HTTP 200 with `found: false`; malformed journals return HTTP 409. Unfinished intents, inconsistent journals and uncertain cleanup refuse recovery. Absence is a lookup result, not authorization to reset or launch. Lookup never calls the runner, creates an operation, kills a PID or deletes evidence. An absence response alone does not authorize a new launch or resetting the agent's started marker.

## Future mutation contract, not implemented by lookup

A complete recovery transaction needs control-plane compare-and-swap retirement and durable client history. Bind recovery to node identity, generation, original request key, challenge ID and expected progress revision. Serialize it against the running agent and concurrent operator recovery. Persist recovery intent before changing current progress; preserve the old receipt, status and reason in immutable history before advancing to another challenge.

For a lost control-plane reply, query authenticated status for that exact challenge and recover its exact accepted result. Do not extend the original acceptance validity. If it is already expired, retain that acceptance as history and require fresh qualification. A fresh challenge requires a distinct request key and operation ID after safe retirement of the prior attempt.

A completed receipt with verified cleanup provides evidence for safe retirement, whether smoke succeeded or failed. An unfinished intent, malformed journal or unverified cleanup blocks automatic retirement. A started local attempt with no helper record is ambiguous: safe advancement requires an authoritative serialized absence check and a durable tombstone preventing a delayed request from launching the old ID. Until that contract exists, keep it blocked. Never use a stored PID as ownership proof or erase a journal to make a retry appear fresh.

Generation change and normal accepted-result renewal currently clear local progress; the future retained-history design must also cover those paths. Control-plane retirement must reject stale compare-and-swap revisions and prevent late results from reactivating retired qualification. Policy revocation, certificate/node revocation and current-generation validation still apply independently.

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
