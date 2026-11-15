# Read-only retained-root inventory: initial implementation

Status: implementation and focused verification in progress. This is the next foundation after the [retirement contract](checkpoint-reboot-retirement.md), not authorization, reboot fencing, executor recovery, collection or quota release. Existing quarantines remain held.

`InspectRecoveryInventory` accepts the registered root descriptor, original fleet profile/limits and host generation, authenticated node identity and original CP owner/project/machine claims. The API checks consistency, not authentication of those supplied claims. No ordinary fleet/manager is opened. The Linux reader opens the protected ancestor chain without symlinks, acquires nonblocking shared locks on existing directory FDs, enumerates relative to held FDs, and hashes regular files. It neither creates files nor repairs journals. A second enumeration/hash pass under retained locks and named-root identity checks rejects observed changes. Unsupported platforms refuse.

Limits: 16,384 total directory entries (including directories), 128 GiB total bytes hashed per pass, 1 MiB per metadata file and 8 MiB aggregate metadata. The final graph must additionally satisfy its existing node, edge, owner and canonical byte limits. Cancellation is checked during traversal and payload reads. Inputs exceeding any limit are refused, never truncated. Files must have a single link; nonregular objects, symlinks, mount-device changes and writable foreign namespaces refuse. A leftover Unix API socket therefore remains unsupported in this first increment.

## Coverage and refusal boundaries

| Family | Initial behavior |
| --- | --- |
| `runtime-base-profile.json` | Exact typed workspace/base-profile binding, represented as nonselected root context in the graph. |
| `fleet/<operation>.json`, `fleet/<owner>/` | Every route is decoded; canonical owner and restart/resume aliases resolve explicit CP owner claims, exact base profile and derived runtime identity. Directory identities are bound. |
| `persistent` | Ordinary starting/running, completed stop and stop-intent records; exact command/profile/status phase checks. Unfinished stop and unsupported phases refuse. |
| `persistent-ownership` | Prepared/launched and optional containment records; exact old boot, helper/runtime provenance and observed retained file/directory identities. Missing launched proof refuses. |
| `persistent-lineage` | Complete five-phase ordinary restart, exact predecessor/successor/command/generation and source disk-seal identities. Typed retired predecessor must be absent; incomplete phases refuse. Cold-origin restart refuses. |
| `persistent-checkpoints` | Complete no-NIC suspend and warm-resume intent/result pairs with matching route, manifest and exact prepared/launched runtime identities. Abort, recovered exit, cold origins, incomplete phases and additional stop/exit histories currently refuse. |
| `checkpoint-artifacts` | Manifest, ownership, original publication provenance and all four published payloads verified against retained bytes and observed directory/file inodes. Ownership is validated directly from the held snapshot using the existing pure validator; no nested store lock is acquired. |
| `guest-exec` | Root-owned 0700 directory and 0600 permanent intent/result/expired records; exact exec/hash/start-operation binding to an authenticated owner route and prepared runtime. Intent-only remains unknown; interrupted expiry may retain both result and tombstone. No expiration, replay or output removal occurs. |
| `checkpoint-captures` | Present complete known payloads must match the corresponding published manifest; unknown files refuse. |
| `persistent-disks` | Exact prepared root/data disk identities, sizes and ownership; work-directory firecracker/jailer pins (root-owned 0555), jailed executable identity, kernel and optional initrd pins (runtime-owned 0600); warm immutable memory/state backing payloads. Other files and unsupported object kinds refuse. |
| Cold recovery/disposal/launch/contained, deletions, collections and cleanup journals | Explicit refusal pending semantic adapters; never silently omitted or represented as successful recovery. |
| Qualification, network pool/rebind, guest-exec/files, export/import/restore and paired-snapshot families | Explicit refusal, including otherwise empty unsupported directories. These need separate complete adapters before the real retained lab roots are eligible. |

The observed retained lab root includes qualification, persistent-network and guest-exec families, and sustained-cycle history includes collected and exited checkpoints. Consequently this initial reader **cannot inventory that quarantine successfully**. A synthetic ordinary/warm filesystem test does not change that boundary. Subsequent increments must cover those real families and interrupted cold/launch states before an old quarantine can be considered for retirement.

The pure `checkpoint.Ownership.ValidFor` method checks an already-read record against its manifest. It performs no filesystem access or authorization. Calling the locking checkpoint-store reader while the inventory walker held shared directory locks caused a disposable test deadlock; the corrected reader validates the bytes it already owns without dropping exclusion or raising timeouts.

Focused tests use actual protected temporary directories, real inode identities and file bytes, multiple owners/projects, completed restart records, and warm checkpoint payload/backing files. They do not start a VMM, touch a quarantine, infer executor death, or release CP reservations. Linux-root execution evidence and final source-review status must be recorded separately from compilation and native structural tests.

The `d004b33` Linux-root fixture run passed after the nested-lock correction, but review found that its synthetic layout omitted real runtime staging binaries/kernel/initrd and publication provenance. The follow-up fixture creates those exact pinned files and uses the actual checkpoint publisher to generate provenance, with missing/corrupted artifact and substituted-provenance rejection cases. Execution and review of that follow-up are recorded below; the earlier pass alone does not qualify the corrected layout.

## Exact-revision verification

Revision `eebf833` received a completed source review with no remaining blocking findings for this bounded read-only increment. Its static Linux ARM64 test binary SHA-256 is `ad278762e481c43c7fb636b85f3d0da1ba74a41529d4e505284637bae4828b34`.

Root executed that binary in owned isolated local Linux-root containers. Ordinary inventory, completed restart and their negative cases passed. The first warm test failed with `ENOSPC` because the container's `/root` tmpfs was only 128 MiB; the actual checkpoint publisher materializes the memory payload. That failed run remains separate evidence. With `/root` increased to 1,100 MiB and the container memory limit set to 1,536 MiB, the **same binary** passed the focused warm test in **1.26 s**. All nine preexisting containers were preserved and both owned test containers were removed. Native structural race tests passed in 1.589 s; Linux ARM64 vet and diff checks passed.

Private verification records are retained under `agents-cloud-reboot-inventory-eebf833-3c8577727662` and `agents-cloud-reboot-inventory-eebf833-warm-aa3ba87f5776` in the coordinator's local evidence directory. These results qualify the documented temporary-filesystem adapters only. No VMM was launched, existing quarantine was inventoried, authenticated registration was issued, or reservation was released. Unsupported live sockets and the qualification/network/collection/cold families continue to prevent use against the retained lab roots. Complete inventory, execution fencing, recovery authority, typed retirement/collection and installed reboot acceptance remain separate pending work.

## Guest-exec adapter verification pending

The guest-exec increment additionally enforces 1,024 permanent execution identities per owner and 65,536 bytes per record, within the existing whole-root metadata limits. Private result payloads are decoded only for bounded shape/binding validation; graph nodes retain inode metadata and a content digest, never command/output bytes. An intent hash is not reconstructed authorization: CP/source claims and future authority remain required. Unknown outcomes and expired tombstones are preserved as observed, without inventing a successful execution or exit.

Linux ARM64 compilation and vet pass for this increment; protected-filesystem root tests are prepared but have not yet been executed. Fixtures cover intent-only, completed, unknown, expired and interrupted-expiry records, unchanged replay, and orphan/binding/shape/permission/size/namespace corruption. Existing unsupported qualification, network, collection, cold/import and transfer families still refuse. No quarantine inventory or release is claimed.
