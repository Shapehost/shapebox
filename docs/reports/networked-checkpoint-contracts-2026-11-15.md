# Networked checkpoint source and Linux contract validation

Combined source `f051e28` adds the qualified guest network snapshot and RAM rebind sequence, control-plane source/current qualification checks, host staged restore and durable acknowledgement before activation, the typed network journal reader, and the external witness workload strategy. Host implementation `4345c47`, control-plane `2014433`/`1fb5e14`, and workload `056eba8` received exact source review with no blocking findings. The composition preserves the shared `NetworkRebind` field and adds `CheckpointNetwork` evidence.

Actual Linux ARM64 root containers passed 61 host cases and 43 forwarding cases without skips. These cover paused-load ownership, exact rebind/activation evidence, acknowledgement durability ordering, journal partial phases and foreign records, allocation preferences and capacity fallback, and typed forwarding cleanup refusal. Kernel observations are faked in these suites; no real packet isolation claim follows.

The guest protocol container passed 39 cases. The explicit real-namespace opt-in test was skipped and receives no credit here. The earlier real-namespace guest rebind result remains documented separately; it does not validate this combined microVM path.

Three focused PostgreSQL race tests passed in 3.959 seconds on the combined source: network capability/discovery binding including fresh Resume revocation, existing managed checkpoint authority/holds, and existing restricted-network qualification. Four Python workload-validator tests passed. These do not prove actual endpoint traffic across microVM checkpoints.

The first preliminary container run failed because `/run` was read-only and transaction-lock files could not be created. The same preliminary binary passed after adding a private `/run` tmpfs. Both logs are preserved separately from the final combined-source runs.

[Raw logs, source hashes, scope and exclusions](evidence/networked-checkpoint-contracts/index.json). Actual image build, complete CLI composition, installed networked warm restore, public traffic and deny probes, failure recovery, normal cleanup, source pins and parent application preservation remain required. PR #128 stays a draft. The separate 100-cycle disk run is unchanged and has its own evidence.

## Historical collection and CLI composition

Revision `3c95410` composes pending PR123 source `e566486` without changing the active remote build, and adds the complete explicit network CLI wiring. Exact merge review found no blocking findings: network history validation precedes authenticated collected-disk subtraction, and both journal families remain in the forwarding verifier. PR123 itself remains draft pending the live reliability result.

On this composition, affected PostgreSQL race tests passed in 3.872 seconds and 28 Python fixture/configuration tests passed. The expanded actual Linux root contract suites passed without skips; exact case counts and logs are in the evidence index. The first expanded host run failed because collection fixtures create protected files under `/root`; the same binary passed with a private mode-0700 `/root` tmpfs. This container correction is separate from the earlier `/run` setup failure.

Source integration is complete for this draft path. Actual immutable guest image build and installed microVM acceptance are still pending, including packet gating, public workload continuity, recovery, normal cleanup and independent preservation checks. No live lab source was replaced.

## Networked historical file cleanup regression

Test-only `7522ed0` (integrated as `03ad422`) exercised restricted-network startup, two warm suspend/resume cycles with valid staged/rebind/activation proofs, and historical file cleanup from independently decoded PostgreSQL records. Three affected integration race tests passed in 4.710 seconds. Changed network metadata was rejected, transfer quota remained held until the typed terminal release, replay preserved a newer transfer hold, and checkpoint debt remained unchanged. A temporary Go source overlay restoring the old pointer comparison failed at the intended decoded-history assertion, establishing regression sensitivity. This is control-plane contract evidence with synthetic runtime receipts, not actual microVM execution.
