# Networked checkpoint source and Linux contract validation

Combined source `f051e28` adds the qualified guest network snapshot and RAM rebind sequence, control-plane source/current qualification checks, host staged restore and durable acknowledgement before activation, the typed network journal reader, and the external witness workload strategy. Host implementation `4345c47`, control-plane `2014433`/`1fb5e14`, and workload `056eba8` received exact source review with no blocking findings. The composition preserves the shared `NetworkRebind` field and adds `CheckpointNetwork` evidence.

Actual Linux ARM64 root containers passed 61 host cases and 43 forwarding cases without skips. These cover paused-load ownership, exact rebind/activation evidence, acknowledgement durability ordering, journal partial phases and foreign records, allocation preferences and capacity fallback, and typed forwarding cleanup refusal. Kernel observations are faked in these suites; no real packet isolation claim follows.

The guest protocol container passed 39 cases. The explicit real-namespace opt-in test was skipped and receives no credit here. The earlier real-namespace guest rebind result remains documented separately; it does not validate this combined microVM path.

Three focused PostgreSQL race tests passed in 3.959 seconds on the combined source: network capability/discovery binding including fresh Resume revocation, existing managed checkpoint authority/holds, and existing restricted-network qualification. Four Python workload-validator tests passed. These do not prove actual endpoint traffic across microVM checkpoints.

The first preliminary container run failed because `/run` was read-only and transaction-lock files could not be created. The same preliminary binary passed after adding a private `/run` tmpfs. Both logs are preserved separately from the final combined-source runs.

[Raw logs, source hashes, scope and exclusions](evidence/networked-checkpoint-contracts/index.json). Actual image build, complete CLI composition, installed networked warm restore, public traffic and deny probes, failure recovery, normal cleanup, source pins and parent application preservation remain required. PR #128 stays a draft. The separate 100-cycle disk run is unchanged and has its own evidence.
