# M3 bounded file-stream transport — 2026-11-14

Status: **bounded CLI file-stream acceptance passed** in run
`service-split-005db5f2129f` (470.973182s), tested product source `5cc9e14`,
with verified normal cleanup and all 843 source hashes reverified afterward.
No web UI delivery or full M3-02/M0–M7 completion is claimed.

## Implemented scope

The version-2 contract/engine now has guest bridge, signed helper/runtime,
metadata-only CP admission, dedicated node/data relay and CLI integration.
Explicit bounds are 64 MiB per file, 64 KiB chunks and 16 KiB metadata. Separate
fresh Commit authority is required after upload byte verification; EOF alone
cannot publish. Downloads use an immutable private guest spool with bounded
retention, explicit release and exact full replay rather than offset resume.
Source capture remains best effort, not an atomic filesystem snapshot.

CLI commands `file-upload`, `file-download`, `file-transfer` and `file-cancel`
preserve file-v1. Uploads retain the same input descriptor across bounded hash
and transfer passes. Downloads verify bytes/status in private same-directory
staging, fsync and atomically create a new output without overwrite. Local retry
records contain metadata identity/digests, not payloads or source paths.
Committed upload replay remains committed; cancel cannot pretend it was undone.

The combined run below establishes its explicit guest transfer/lifecycle
observations. It does not establish physical TTL sweeping, browser progress/cancel
UX or every lifecycle/fault case. See [implementation and acceptance design](../file-streaming-implementation.md).

## Review/test findings and corrections retained

| Finding | Correction and validation boundary |
| --- | --- |
| Reusing a metadata destination could retain omitted fields from an earlier decode | Shared metadata decoding uses a fresh value; strict metadata framing remains bounded |
| Missing payload terminal frame could become clean EOF through the relay pipe | Protocol distinguishes missing terminator from successful completion; gateway tests separately cover missing-terminal and corrupt payload cases |
| Separate database clock evaluations could make a computed lifetime exceed its exact bound | Admission and grant windows now derive start/end from one observed database timestamp; exact lifetime limits remain enforced |
| Attachment expiry could cross between live query and renewal UPDATE; zero affected rows were ignored | Exact live-attachment guarded UPDATE returns current DB time and rejects no-row result before fresh grant signing |
| Cleanup could reacquire capacity holds for an already committed upload | Automatic cleanup excludes committed state; explicit release returns unchanged committed metadata without a released claim |
| Released client receipt skipped descriptor binding | Present descriptor requires exact receipt digest; absent descriptor requires empty digest; late committed receipt is allowed only as nonterminal releasing metadata |
| Existing local output could be discovered only after a guest download spool was prepared | CLI rejects existing output before API admission; exclusive final publication remains race-safe, with bounded authorized release after a later publication failure |

These findings are preserved as source-development history, not failed live
acceptance attempts. Exact test logs determine their individual proof scope.

## Final reported source validation

The root integrator reported these actual Linux results:

| Check | Result |
| --- | --- |
| Guest file-stream bridge | Pass, 1.199s |
| Shared stream contract/framing/engine | Pass, 2.325s |
| Execution grants | Pass, 1.158s |
| User client | Pass, 4.970s |
| CLI | Pass, 1.118s |
| Host runtime FileStream checks | Pass, 1.019s |
| Local helper | Pass, 1.100s |
| Actual PostgreSQL machines FileTransfer/Desktop/Terminal selection | Pass, 41.476s |
| Actual PostgreSQL HTTP FileStream/Desktop/Terminal selection | Pass, 27.535s |
| Migrations | Pass, 22.767s |
| Affected vet | Pass |
| Delivered source manifest | 843 files verified |

Do not reconstruct unrecorded invocation flags from these package results.
Four runtime binaries were built. A separate build command mistakenly named a
nonexistent `node-helper` final target; that command failure is retained rather
than described as a successful all-target invocation. The helper is supplied by
`node-agent`; the valid runtime binary builds are separate evidence.

The fresh Ubuntu candidate completed successfully, as recorded below. That
build does not establish actual 64 MiB transfer or combined runtime acceptance.
Attempt 1 normal cleanup is independently verified in its retained result.

## Runtime acceptance scope

The final fixture exercised actual 64 MiB and zero-byte CLI upload/download with exact
hashes and independent guest readback, same-machine/peer control progress,
create-only local output, immutable commit replay, denied roles and a real
foreign-project route, prepared-before-bytes release and cold persistence. Incarnation denial must
use a still-pending transfer and its exact issuer session so that neither a
terminal phase nor a foreign session is the reason for rejection. The final run below records those observations; source tests for malformed
framing/path/replay remain distinct.

The final run exercised partial-stream cancellation as well as prepared cancel.
Active membership revocation during I/O and all uncertain cleanup cases remain
separate gates; a prepared cancel alone would not prove midstream drain. Normal final deletion, staging/accounting
release, owned resource cleanup and parent/network preservation are required for
a combined pass. Maintenance cleanup after failure remains a separate result.

No web UI is implemented in this slice. Independent-host/storage, private
preview domain isolation, compressed-publication rollout, retention/GC and the
broader original plan remain open.

## New candidate image

One new pinned Ubuntu candidate built successfully at `/var/lib/agents-cloud/linux-images/candidate-r0EjLL2Z` in 31.997 seconds. It includes the explicit fixed-port guest file-stream service and guest binary SHA-256 `8a7b769116821096d5e95e2e844055e81ca7aa1e1f283dc39992f64ec1b43d2e`. This is a build result, not runtime acceptance or byte-reproducibility proof. Existing candidates were not modified.

Retained source evidence: [Linux validation](evidence/m3-file-stream-transport/linux-validation.txt), [source manifest](evidence/m3-file-stream-transport/source-manifest.json), [fresh parent baseline](evidence/m3-file-stream-transport/parent-before.json).

## Runtime attempt 1 — failed, normal cleanup verified

Run `service-split-2fba67f9dfec` at source `7db20ae` failed with
`Candidate CLI exec failed; no automatic retry`. The retained
[result](evidence/m3-file-stream-transport/runtime-attempt1-result.json) records
`passed:false` and `cleanup_verified:true`. File-stream progress remained at
`upload`, with `completed:false` and `cold_restart_verified:false`; no successful
transfer or concurrent-execution result is inferred.

At attempt 1, the authoritative source inventory was `/tmp/file-stream-runtime-source.json`,
with 843 entries and SHA-256 `db423bc9016ad0cf467f254757124213ce5ba4145e55026076f2970817bda730`.
Earlier intermediate synchronization receipts are not substituted for this final
manifest. Attempt 1 runtime result and source evidence are linked above; later
source inventories must remain distinct. No code changes or remote actions were
performed for this documentation update.

Attempt `service-split-2fba67f9dfec` failed at concurrent CLI execution during
upload; normal cleanup passed. Both CLI processes used the same private profile,
which is exclusively locked for each client lifetime. The fixture now creates
a separate authenticated transfer profile and retains the existing control
profile. This tests independent runtime channels, not concurrent processes
sharing one CLI state directory. The failed attempt remains retained; it does
not establish successful file transfer or concurrency acceptance.

## Corrected fixture and attempt 2

Source `85ceed74604f139e755586153022aeaa8478c80a` separates transfer and
control CLI profiles, respecting each profile's exclusive lifetime lock.
The corrected fixture uses the exact issuer session for session-bound transfer
operations and a valid pending transfer when testing generation fencing.
A ticket request against an already committed transfer is denied independently
of generation and would not prove incarnation fencing. These corrections were exercised in attempt 2 at `185ef29`; its partial
observations and failed outcome are recorded below. No combined pass is claimed.

Those were the remaining gates before attempt 3; its final result below records
actual 64 MiB/zero-byte transfer, concurrency, authorization, cancellation,
cold persistence and normal cleanup. UI
and broader M3-02/full-project gates remain open after any bounded CLI pass.

Attempt 2 source manifest SHA-256 is
`c482dbe720efbe5faf957bcffe45d9d1e073dd96cf06472937672dbdcdd7a652`;
843 source files were verified. The parent-after-attempt-1 comparison matched
the fresh baseline for containers, services and firewall. Forwarding was 0 and
no owned network namespaces remained. This preservation result does not convert
attempt 1 into a successful transfer run; attempt 2 requires its own final checks.

## Runtime attempt 2 — partial transfer proof, cancellation failed

The retained [attempt 2 result](evidence/m3-file-stream-transport/runtime-attempt2-result.json)
records `passed:false`, `cleanup_verified:true` and
`Unexpected transfer CLI result: file-cancel`. The failure followed 786432
partial-upload bytes. It does not establish successful partial cancellation.
Zero-byte transfer and cold restart were not reached.

The JSON does establish these bounded observations before failure:

- Full 67108864-byte upload in 37.913402265s, SHA-256
  `281e519df3077b557c6b03f5da83c4e8d397219259615dd7c3308f89cae8f2a6`;
  verified download and independent guest hash.
- Separate transfer/control sessions, same-machine and peer exec during upload,
  and exact committed receipt replay.
- Viewer upload/download, outsider, valid foreign-project route, private metadata
  and unauthorized ticket denials; cross-machine lookup denial.
- Existing local output preserved.

Parent-after-attempt-2 containers, services and firewall matched baseline.
These successful checks and normal cleanup do not override the failed result.

Source review identified a mismatch when CP retained the expected upload
descriptor after the guest returned a released receipt without a descriptor;
the client correctly rejects inconsistent receipt metadata. The CP correction was subsequently validated and exercised in attempt 3 below. This is a source finding, not a claim that captured CLI stderr
proved that exact cause. Subsequent attempt 3 supplies corrected cancellation, zero-byte/cold persistence
and normal-cleanup acceptance below.

## Release correction validated before attempt 3

Exact correction `5cc9e14` was reviewed with no blocking findings. Actual
PostgreSQL `TestFileTransfer` race tests passed in 8.008s, including expected
reserved/partial descriptor replacement and verified-stage release cases
(3.30s combined). The [safe regression log](evidence/m3-file-stream-transport/release-regression.txt)
records the named cases and rebuilt control-plane SHA-256
`4cef9d08c7ab073d0150a52c7c0ce98b192ef9799f88d8da880e1bed56684005`.

The new source manifest is
`4c1903bd0f95b09cd47f903472c761e171588a90fbf2eea1eadb3180d7fae560`.
These database regressions preceded attempt 3. The live observations below,
not this database pass alone, establish partial cancellation, zero-byte transfer,
cold persistence and combined normal-cleanup acceptance.

## Final attempt 3 — bounded CLI acceptance passed

[Run result](evidence/m3-file-stream-transport/runtime-attempt3-result.json):
`service-split-005db5f2129f`, 470.973182s, `passed:true`,
`cleanup_verified:true`. Product source was `5cc9e14`; final source manifest
SHA-256 is `4c1903bd0f95b09cd47f903472c761e171588a90fbf2eea1eadb3180d7fae560`.
All 843 [source entries](evidence/m3-file-stream-transport/source-manifest.json)
were reverified after the run.

The actual CLI/guest path passed:

- 67108864-byte upload in 38.006261399s and verified download, with SHA-256
  `281e519df3077b557c6b03f5da83c4e8d397219259615dd7c3308f89cae8f2a6`.
- Same-machine and peer execution during upload, independent client profiles,
  exact committed receipt replay and existing local output preservation.
- Viewer upload/download, outsider, real foreign-project route, private metadata,
  unauthorized ticket and cross-machine denials.
- Cancellation and release after 720896 partial-upload bytes, zero-length
  transfer, and prepared-before-bytes cancellation.
- Cold-restart persistence and old-generation **Prepare** denial using the valid
  pending transfer/issuer context, rather than a terminal-ticket rejection.
- Complete product stage and normal final cleanup. Forwarding was 0 and no owned
  network namespaces remained.

[Final parent snapshot](evidence/m3-file-stream-transport/parent-after.json)
matched [baseline](evidence/m3-file-stream-transport/parent-before.json) containers,
services and firewall. Earlier failed attempts remain retained and are not
converted into passes by this later run.

Next product increment is the isolated file-transfer UI: capability/role gating,
verified download save, progress/cancel and exact recovery with browser evidence.
It has no live acceptance in this report. Broader fault/revocation coverage,
physical retention enforcement, private previews, independent resources and
full M0–M7 remain open.
