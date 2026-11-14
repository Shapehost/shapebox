# Compressed local storage contract — 14 November 2026

Status: bounded local codec/storage contract passed. Source
`b4c0cb119d0c2ff1ac9f74ba22fbfefe62f53d1c`; no CP admission enablement,
managed compressed guest restore, independent-host recovery or full M4 claim.
The branch was rebased onto merged PR #77 to publish independently of the ongoing
generation-measurement work. [Source equivalence](evidence/m4-compressed-local-storage/rebased-source-equivalence.json)
confirms all 21 tested package/tool files are byte-identical after that rebase.

## Executed source and storage evidence

The [source manifest](evidence/m4-compressed-local-storage/compressed-lab-source.json)
and [actual results](evidence/m4-compressed-local-storage/compressed-lab-results.json)
record 21 matching delivered files and no source mismatch. Linux/AMD64 race tests,
vet and build passed in the isolated lab; [source-test output](evidence/m4-compressed-local-storage/compressed-lab-source-tests.log)
includes protected-record rejection cases and actual codec/engine/S3 tests. Separate
Linux/ARM64 container summaries remain in the evidence directory and do not replace
the actual local S3 acceptance.

Run `186cf716dd6e847b8b2a683652ae7e2e` executed all four modes against the authorized
local storage fixture:

| Mode | Exit | Seconds | Evidence scope |
| --- | ---: | ---: | --- |
| prepare | 0 | 1.180720337 | Publish v1 and mixed raw/zero/gzip v2; pinned exact-pair reconstruction |
| verify | 0 | 0.523012717 | Reload immutable plan and verify both positive publications |
| negative | 0 | 1.109977340 | Wrong pin before writes; injected successful-PUT reply loss; corrupt/missing gzip rejection and repair |
| cleanup | 0 | 0.298144977 | All eight exact owned keys deleted and GET absence verified |

The [actual log](evidence/m4-compressed-local-storage/compressed-lab-actual.log)
and structured results retain the original receipts. The negative publication uses
a separate project namespace, so corruption cannot affect shared positive objects.
Reply-loss is injected after a successful real PUT; it is not a network-failure
experiment. The protected canonical record remains available for exact cleanup
replay. Cleanup never lists or deletes a whole prefix.

[Preservation evidence](evidence/m4-compressed-local-storage/compressed-preservation.json)
records equal current parent containers, services, normalized firewall and VM
networking. Historical baseline differences are not remediated by this task.

## Integrity and resource limits

The opt-in v2 APIs preserve existing v1 defaults and wire hashes, stable manifest
locator, encoded and decoded hashes, bounded single-member decompression, complete
pair verification and pin checking before scratch writes. Encoder output is pinned
to the explicit Go 1.27.3 profile. The local tests do not authorize changing the
format for an existing CP command or publication identity.

Linux process RSS observations are retained in the actual-results resource reports.
Measured maximum RSS was 109676 KiB for prepare, 100600 KiB for verify,
125432 KiB for negative checks and 87048 KiB for cleanup. These measurements
include fixture source construction, plan regeneration, in-memory objects and
verification outputs. They are whole-fixture high-water marks, not a worker-memory
budget or an allocation ceiling. The codec's approximately 24 MiB reconstruction
payload and engine's approximately 32 MiB publication payload overlap exclude
runtime/SDK/metadata/GC overhead. The existing 40 MiB publication staging reservation
is disk accounting, not heap/RSS enforcement; it is not qualified as a memory limit.

Rejected or interrupted publication can leave uploaded orphan chunks before a
manifest conflict is discovered. This fixture accounts for its exact known keys;
product remote-debt and retention policies must remain explicit. Disposable cleanup
does not implement production garbage collection.

## Remaining gates

CP selectors must be immutable at admission and survive dispatch, grants, helper
validation, node journal replay, cancellation and historical release. Capability
rollout, real worker process-memory/concurrency controls, actual compressed managed
restore/boot after local-source removal, and full recovery/cleanup acceptance remain
pending. Production v2 admission is disabled. Compression does not reduce fresh
generation-validation hashing. Independent storage/provider durability, second-host
restore, physical power loss, retention/GC and the original M0–M7 gates remain open.
