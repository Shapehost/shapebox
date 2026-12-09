# Managed restore from a verified publication

This path creates a new managed Linux machine from an immutable verified publication. It uses the normal project API, node command delivery, root helper and runtime observations. The original local snapshot pair and source machine are not required. The publication must retain its remote reservation, have an accepted completion, and have no cancellation or cleanup debt. This is separate from qualifying an independent storage provider and second physical host.

## Admission and execution

`POST /v1/projects/{project}/publications/{publication}/restore` accepts a durable `key` and returns the new machine and replay flag. The CLI exposes `shapebox user publication-restore` with `--publication`. Project mutation authorization and normal session CSRF rules apply.

Admission selects a currently qualified target for the original pinned artifacts, runtime profile and identity-reset initrd. It creates a fresh machine, assignment, operation and restore identity, reserves machine resources plus 40 MiB staging, and retains a publication reference. Repeating the key returns the same machine. Source-node readiness is not an admission dependency.

The Version 4 command binds the publication ID, exact canonical manifest digest, backend identity and retained snapshot manifest. The node's protected operator configuration supplies storage credentials; neither credentials nor caller-supplied host paths enter the command. A dedicated worker imports one pair at a time without holding the node's general client mutex across network calls.

The root helper owns final machine disks. Begin, each bounded write and Seal require distinct fresh execution grants bound to the exact command, target generation and operation. Writes use fixed-length binary framing, bounded metadata and at most 8 MiB payload, exact role/index/length/digest validation and an identity-bound acknowledgement. Network body reads occur before the fleet lock. The helper checks its current full artifact generation; no metadata-only digest cache is introduced.

The node checks the publication manifest pin before Begin. Reconstruction validates the pin again and uses that same fetched manifest for every chunk. The helper seals only after full disk hashes and fsync succeed. A durable prepared record fences further writes and gates normal runtime start. The existing pre-init identity reset creates the new OS/SSH identity before guest-agent startup.

## Recovery and accounting

A completed Begin can be retried under the same command. Chunk reconstruction can replay writes while receiving; a prepared helper receipt can be recovered without reopening backend credentials. A Version 2 cold restart keeps the restored identity and disk owner and does not download the publication again.

Import staging and the publication reference are released only after an exact accepted initial successful runtime observation, or verified explicit machine deletion. Failure and uncertainty retain holds. The remote publication charge remains independent of successful restore.

Interrupted initial allocation is not fully recoverable yet: a crash after durable intent but before the complete disk ownership record can retain an unbootable import. Replay does not adopt uncertain files or free its resources. The [import abort increment](reports/m4-publication-import-abort-2026-11-14.md) cleans up exact owned partial pairs or provably empty allocations. Materialized files without ownership records still require explicit recovery. This implementation must not be described as covering every import crash point.

## Acceptance boundaries

Source tests cover target selection with source-node unavailability and deleted local snapshot metadata state, immutable command/replay binding, grant scopes and revocation, quota/reference retention, missing/corrupt objects, pinned manifest changes, helper ownership, prepared recovery and cold starts. [Live managed restore](reports/m4-publication-managed-restore-2026-11-14.md) passed after local source-pair deletion, including fresh identity, retained markers, cold restart and cleanup. A successful same-VM local-store test does not establish independent-host or off-host durability, RAM/session restoration, application-consistent capture or general remote garbage collection.

## Abort protocol

Use `shapebox user publication-restore-abort --machine ... --request ...` or the project machine abort endpoint while an initial publication restore has not started. The durable request fences new grants; node drainage and an exact helper receipt precede reservation/reference release. The publication remains intact. A superseded result means runtime execution won and the normal machine lifecycle/deletion path applies.

A restore whose publication can never be restored ends on its own ([SNP-56](security/findings-register.md#snp-56) (a)). The node reports every failed import with its closed class; at the fifth consecutive `integrity_mismatch` or `store_missing` failure (failures of other classes neither count nor reset the count) the control plane requests this same abort under the key `publication-restore-terminal:<restore operation>`. Drainage, the helper receipt and the release follow as above; the restore operation ends `failed` with `failure.class` and `failure.attempts` instead of `canceled`. An abort already requested by a user owns the restore, and a terminal restore refuses a user abort with 409.

[Live import-abort acceptance](reports/m4-publication-import-abort-2026-11-14.md) passed after an observed 8 MiB reconstruction chunk: the exact node resumed, drainage preceded removal and reservation release, no guest boot occurred, and the original publication remained reconstructable. Initial allocation without durable ownership is still a separate recovery gate.
