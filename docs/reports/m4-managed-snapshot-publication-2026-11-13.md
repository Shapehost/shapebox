# Managed snapshot publication — 13 November 2026

Managed local publication passed actual run `service-split-5da53d8df206` in **1235.337350 seconds**, with cleanup and unchanged current parent containers/services/firewall. The Go implementation is based on `1305742416ac14dbf199ebeaa49319c8087ed21a`; corrected fixture source `b3c28cbf74714325adaad47cf2840bacb1f31d8c` matched all **546 source files** before and after execution. [PR #70](https://github.com/ccycv/agents-cloud/pull/70) contains this increment. This is same-VM local-store acceptance; independent-host durability remains unqualified.

## Behavior

Project members can admit, inspect and list publications through authenticated APIs and `vmctl user snapshot-publish`, `publications`, and `publication`. Each admission binds its source snapshot and configured backend identity, reserves logical remote storage plus 40 MiB staging, and fences source deletion. `publication-cancel` works only before dispatch. The control plane persists dispatch before returning work and checks current membership, certificate, operation, generation, qualification and exact enabled backend before granting fresh source access.

The node uses a separate worker and bounded durable journal. It acquires the root helper's sealed source reference, reads bounded chunks under fresh grants, publishes immutable objects and the manifest last, and verifies readback. Existing manifests are fully verified on retry. Result, control-plane completion, helper release and final acknowledgement are distinct durable steps. Historical receipt recovery can finish without loading storage credentials. Startup validates the configured destination without reading credentials; new storage work loads them lazily.

Control-plane operation success records verified bytes; source/staging reservations remain until the helper's exact release receipt is accepted. Remote storage remains charged. Neither `verified` nor `released` changes a local snapshot into an independently durable backup. Product remote retention, deletion/GC and dispatched cancellation remain separate work.

## Configuration

Publication is opt-in. The control plane receives `publication_backend_id`, `publication_backend_sha256` and `publication_backend_scope`, with its existing execution signing key and TLS configuration. It never receives storage credentials or tenant-selected destinations.

The node enables `publication_reconciliation` alongside lifecycle reconciliation and supplies `publication_backend_file`. That file and its absolute `credentials_file` target must be regular files owned by the node's effective UID with no group/other permissions. The destination fields are `version`, `id`, `scope`, `endpoint`, `bucket`, `prefix`, `region`, `allow_loopback_http`, and `contract`. Version is 1 and the initial contract is `s3-conditional-sha256-v1`. `publicationconfig.ReadIdentity` returns the canonical non-secret destination digest used by the control plane. Credential rotation preserves identity; a changed destination does not.

Credentials contain `access_key_id`, `secret_access_key`, and optional `session_token`. No environment credential discovery is used. Plain HTTP is accepted only for an explicitly enabled literal loopback destination with local scope. Other destinations require the adapter's validated HTTPS endpoint. `independent_unqualified` names placement intent, not completed provider qualification.

## Source validation

- Initial configuration, userclient and CLI race tests passed. The first node suite exposed an error-variable shadowing bug that returned an old not-found error after successful publication. That failure is retained separately.
- Corrected publication recovery tests passed in 2.633 seconds; the full node-client race suite then passed in 12.933 seconds.
- PostgreSQL publication tests passed in 24.846 seconds, migration tests in 2.478 seconds, and selected machine HTTP tests in 1.927 seconds.
- The startup credential fix passed configuration and node command race tests in 1.029 and 1.019 seconds.
- Affected vet checks, Linux command builds, Python compilation, five paired-fixture tests and `git diff --check` passed.
- All 545 transferred source hashes matched the product commit before live execution.

The recovery tests cover ambiguous manifest writes, lost completion replies, lost node journal after control-plane verification, lost helper-release replies, lost final acknowledgements, changed backend identity, immutable journal receipts and independent worker locking. PostgreSQL tests cover grants, revocation, operation-state drift, source fencing, transactional rollback, quota release order and exact replay. These are software tests, not process-crash runtime qualification.

## Live acceptance scope

The opt-in paired-snapshot fixture uses the existing loopback-only SeaweedFS store in the isolated VM. Candidate preflight counted 268,435,456 bytes of nonzero 8 MiB chunks, with 1,915,432,960 storage bytes available before workload changes. This is a capacity observation, not a guarantee for arbitrary snapshots.

The passing trace checked admission replay and deletion exclusion, managed upload and release, retained remote charge, local source-pair deletion and reconstruction from stored objects. A root-only verifier restricts itself to the exact VM and a unique fixture namespace; it reconstructs at most 3 GiB onto exclusive XFS scratch files, fsyncs and independently hashes both disks. Disposable cleanup deletes only the verified manifest and its exact known chunk keys, checks absence and releases the fixture's remote charge. This cleanup is not a product GC API.

The trace does not inject a worker process crash and does not boot remotely reconstructed disks. Independent-storage durability, independent-node restore, interrupted upload cleanup and full M0–M7 exit gates remain open.

## Retained first attempt

Run `service-split-50c9d5520a4e` failed in 2.775886 seconds because the prior Ubuntu candidate guest-agent bytes did not match the newly built binary. Its cleanup passed. The current parent container set, running services and normalized firewall digest were unchanged across the attempt. No publication or guest boot credit is taken from this run; fresh matching candidates are being built. The failure receipt and source validation logs are retained in [the evidence directory](evidence/m4-managed-snapshot-publication/).

Root and coordinator source review of `1305742416ac14dbf199ebeaa49319c8087ed21a` found no blocking issue for the bounded successful-publication path. Actual node process-crash qualification and fairness/backoff across multiple pending jobs remain separate gates.

## Retained second attempt and fixture correction

Run `service-split-c21587dfcaba` passed qualification and managed guest starts but failed in 223.521315 seconds during the unrelated 15 MB universe index download. The guest reported a completed execution with `timed_out=true`; it was not retried. Cleanup passed. The fixture only installs `hello`, which Ubuntu publishes in [main](https://packages.ubuntu.com/noble/hello), so index updates now fetch the three pinned main suites without the unrelated universe indexes. Signature verification, snapshot date, package execution, cold-restart persistence checks and the 30-second guest-command deadline are unchanged.

## Retained third attempt and wire-shape correction

Run `service-split-81dc15467ac9` reached a ready paired snapshot and publication admission, then its fixture assertion failed in 266.411807 seconds. `snapshotexport.SourceSpec` uses established Go field names (`Root.Bytes`, `Data.SHA256`, etc.); the Python assertion incorrectly expected lowercase fields. The fixture now checks the complete actual wire shape, including nested project/snapshot/manifest identity. Historical Go serialization and command hashes are unchanged. Nine combined Python tests passed, including regressions that reject changed pair bytes/digests and the invented lowercase response. Runtime installation cleanup passed; this failed attempt does not qualify publication completion.

The read-only inventory of the third attempt's exact storage prefix found it empty. Current parent containers, running services and firewall digest were equal across that attempt. Corrected source `b3c28cbf74714325adaad47cf2840bacb1f31d8c` matches all 546 transferred source files. The macOS ARM64 CLI cross-build also passed. Fourth actual trace `service-split-5da53d8df206` subsequently passed as recorded below.

## Passing managed trace

[Run 5da53d8df206](evidence/m4-managed-snapshot-publication/service-split-5da53d8df206.json) published a 2 GiB root disk plus 1 GiB data disk under publication `3ee1d336ea141a00cb2a7e15a899f42b`. The [durable node journal](evidence/m4-managed-snapshot-publication/managed-publication-journal.json) records the exact verified result, control-plane acknowledgement, helper release and final release acknowledgement. The artifact manifest digest is `7c6379640da28fe36c33d533c54f5e032420bc1c1eb8068c84f2e870816af553`.

The source reference blocked deletion while publication held it. Completion released source/staging holds while retaining 3072 MiB remote charge. After the original source and local snapshot pair were deleted, the verifier reconstructed both disks from stored objects, fsynced them and independently matched their full hashes. It removed scratch and verified deletion of exactly **41 objects** in this unique disposable namespace. Only then did fixture-only SQL release the remote charge. The final receipt therefore reports `remote_charge_retained=false`; this is explicit test disposal, not product automatic GC. Normal machine and snapshot reservations were also released, and installation cleanup passed.

The [parent comparison](evidence/m4-managed-snapshot-publication/fourth-parent-preservation.json) found equal current containers, running services and normalized firewall digest. Historical installation-baseline differences are preserved in the raw observations and are not attributed to, or claimed repaired by, this run. The [post-run source comparison](evidence/m4-managed-snapshot-publication/source-comparison-after-live.json) found no mismatches across 546 files.

## Performance and remaining gates

Publication was slow: the observed prepared-journal modification time was `1794602603.390125`, and CP verification completed at `2026-11-13T20:53:05.478519Z`, approximately **582.1 seconds** later. This is a preparation-to-verification observation, not an instrumented end-to-end latency metric. Source inspection explains the dominant cost: each 8 MiB read performs fresh generation validation that hashes all qualified artifacts. A 3 GiB source needs 384 reads; hashing the 3 GiB disk artifacts for each implies approximately 1.125 TiB of repeated hashing, excluding other artifacts and validations. That volume is inferred from code, not measured I/O.

The next work is to make generation validation efficient without hiding artifact/profile/generation changes, followed by live worker-crash recovery. A time-based digest cache alone is insufficient. The current result qualifies one explicitly enabled local 3 GiB functional trace, not general throughput or all supported sizes. Independent storage/source-unavailable second-host restore, reconstructed-disk boot, dispatched cancellation, retention/GC, compression and full M0–M7 gates remain open.
