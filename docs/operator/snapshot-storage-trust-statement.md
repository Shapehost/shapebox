# Snapshot storage trust statement (beta)

Status: the trust statement for the capped beta, published under the owner's
decision of 2026-12-05 ([decisions brief S1](../decisions-brief.md#storage-and-retention),
register D-05). Plan §14 asks for snapshot encryption at rest **or** an
explicit trust statement. For the beta this page is that statement:
**snapshot data is not encrypted at rest**, and the parties named below can
read it. Client-side encryption of published snapshots is planned before GA
([register SEC-03](../security/findings-register.md#sec-03)).

This page describes the code on `codex/network-retention-integration`. It is
not a security review, and no independent object-store provider has been
qualified yet (P0-11, [known gaps](known-gaps.md#snapshot-publications)).

## Beta snapshot scope

Under the [14 December decision](../decisions-brief.md#storage-and-retention),
stop the machine normally and wait for a clean guest shutdown. A forced
stop or missing shutdown evidence prevents a new snapshot. Shapebox
captures the root and data disks together on the source host. It cannot
capture a running machine or preserve RAM or active sessions in a disk
snapshot. Applications that need a consistent recovery point must prepare
their data before shutdown. Shapebox makes no application consistency
guarantee.

In the [recovery view](../snapshot-recovery-view.md), `offline` describes
the stopped capture and `local_ready` records its original durability.
Check `local_available` before relying on the pair. Losing the source
host can lose that copy. Publishing a disk pair and suspending a machine
are separate operations. Capture alone does neither.

## What is stored, and where

| Data | Where | Content | Encrypted at rest by the product |
| --- | --- | --- | --- |
| Local snapshots | The node that took them, on its snapshot volume | Byte copies of the machine's root and data disks | No |
| RAM checkpoints (suspend) | The node that took them, on its checkpoint volume. They are never uploaded | The guest's memory and disk state, so whatever was in memory: keys, tokens, session cookies, decrypted files | No |
| Published snapshots (publications) | The object-store bucket, under the installation prefix: chunks at `projects/<project>/chunks/<raw\|gzip>/<sha256>`, manifests at `projects/<project>/publications/<id>/manifest-v1.json` ([cross-project objects](../security/cross-project-objects.md)) | The root and data disks of a local snapshot, in 8 MiB chunks. `gzip` is compression, not encryption. Memory is never published | No |
| Control-plane database and its backups | The control-plane host and wherever its backups are copied | Snapshot and publication metadata: IDs, project, sizes, states and SHA-256 digests. No disk or memory content | No (see [backup and restore](backup-restore.md)) |

Each project's objects live under its own key prefix. Chunks are not shared
between projects, even when their bytes are equal.

## Who can read it

The beta trusts the following parties with plaintext snapshot data.

| Party | What it can read |
| --- | --- |
| The platform operator (today the owner) | Everything below, because the operator administers the nodes, the object store and the control plane |
| Root, or the node agent's account, on a node | Every local snapshot and RAM checkpoint on that node |
| Anyone holding the node publication credential | Every publication object of **every** project in the bucket, and can delete them. Every node with publication enabled holds the same credential, and so does `control-plane-recovery` when an operator gives it the backend file ([bucket protection](bucket-protection.md#who-holds-bucket-credentials)) |
| The object-store operator | Every object in the bucket. For the beta this is a MinIO server in a VM that the platform operator runs, so it is the same party. When Hetzner Object Storage is used later, Hetzner becomes a party that holds the plaintext, and this statement must be updated before the switch |
| Anyone who gets a copy of the storage media | Node disks, the MinIO VM's disks and any copy or backup of them hold the same plaintext |

Through the product API, a snapshot or publication is restored only into the
project it came from, by a project member with write access. The API never
returns snapshot bytes to a client
([cross-project objects](../security/cross-project-objects.md)).

## What is protected

- **Transport.** The node talks to the object store over HTTPS (TLS 1.2 or
  later). Plain HTTP is accepted only for a loopback endpoint and only when
  configured explicitly (`internal/snapshotstore/s3.go`).
- **Integrity.** Every object carries its SHA-256. Objects are written
  put-if-absent and the manifest is written last and read back. The control
  plane pins each manifest's digest, so every product read (restore, recovery
  verification, collection) refuses an overwritten or rolled-back object
  ([bucket protection](bucket-protection.md)).
- **Deletion.** A deleted object is found only when it is next read. Without
  bucket versioning that loss is permanent, which is why versioning is required
  below.
- **Separation between projects.** Object keys come from the caller's project,
  never from a manifest, and restores and collection never read or remove
  another project's objects (SEC-11, tested against MinIO and PostgreSQL).

**Not protected:** confidentiality against any party in the table above.

## Required configuration for the beta

1. **Bucket versioning is required.** Enable versioning on the publication
   bucket, and set `"require_bucket_versioning": true` in every node's
   publication configuration. The node then refuses to start unless the
   provider confirms versioning is on
   ([bucket protection](bucket-protection.md)). The source default is off.
2. **One object store, run by the platform operator.** For the beta, a MinIO
   server in a VM, reachable only over HTTPS, with its credentials only on the
   nodes and in the backend files the operator gives `control-plane-recovery`. Keep MinIO's stale multipart
   upload expiry on.
3. **Before moving to Hetzner Object Storage** (or any other provider), update
   this statement to name the provider as a party that holds plaintext, and
   qualify it with the provider acceptance runbook
   ([object-store provider acceptance](../runbooks/object-store-provider-acceptance.md)).

## Deletion is not erasure

Deleting a publication records a tombstone. New restores are refused at once,
but the objects stay for the grace period
(`publication_retention_grace_seconds`, 7 days by default) and are then
collected ([publications](publications.md#delete-a-publication)). With
versioning on, a collected object remains as a noncurrent version until a
bucket lifecycle rule expires it. The product sets no such rule, so the
operator must choose one. Copies already in backups of the object store or of
its VM stay until those backups expire. Deleting a local snapshot or a
checkpoint removes the files on the node; it does not scrub the disk.

## What tenants should assume

- Anything in a machine's disks is in its snapshots and publications, and
  anything in its memory is in its RAM checkpoints.
- The platform operator can read all of it. Do not keep secrets in a machine
  that you snapshot, publish or suspend unless you accept that.
- See also [limitations for tenants](../tenant-limitations.md) and
  [what a fork copies](../fork-semantics.md).

## Planned before GA

- Client-side encryption of published snapshot objects before they leave the
  node. This changes the stored format, so it is a design of its own; the key
  ownership and format are not written yet.
- Node-local snapshots and RAM checkpoints are not covered by that plan. They
  remain local and unencrypted. The [14 December 2026 decision](../decisions-brief.md#storage-and-retention)
  requires encryption before any real guest memory upload. Each deployment
  uses its own external key manager, separate from object storage. Bucket
  access must never grant access to decryption keys. Remote suspend stays
  off until [encryption and key management](../design/m5-06-durable-suspend-fenced-recovery.md#25-encryption-and-key-custody)
  are implemented and verified. This statement gives no exception.
