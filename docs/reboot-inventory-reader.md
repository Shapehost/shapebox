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
| `checkpoint-captures` | Present complete known payloads must match the corresponding published manifest; unknown files refuse. |
| `persistent-disks` | Exact prepared root/data disk identities, sizes and ownership; work-directory firecracker/jailer pins (root-owned 0555), jailed executable identity, kernel and optional initrd pins (runtime-owned 0600); warm immutable memory/state backing payloads. Other files and unsupported object kinds refuse. |
| Cold recovery/disposal/launch/contained, deletions, collections and cleanup journals | Explicit refusal pending semantic adapters; never silently omitted or represented as successful recovery. |
| Qualification, network pool/rebind, guest-exec/files, export/import/restore and paired-snapshot families | Explicit refusal, including otherwise empty unsupported directories. These need separate complete adapters before the real retained lab roots are eligible. |

The observed retained lab root includes qualification, persistent-network and guest-exec families, and sustained-cycle history includes collected and exited checkpoints. Consequently this initial reader **cannot inventory that quarantine successfully**. A synthetic ordinary/warm filesystem test does not change that boundary. Subsequent increments must cover those real families and interrupted cold/launch states before an old quarantine can be considered for retirement.

The pure `checkpoint.Ownership.ValidFor` method checks an already-read record against its manifest. It performs no filesystem access or authorization. Calling the locking checkpoint-store reader while the inventory walker held shared directory locks caused a disposable test deadlock; the corrected reader validates the bytes it already owns without dropping exclusion or raising timeouts.

Focused tests use actual protected temporary directories, real inode identities and file bytes, multiple owners/projects, completed restart records, and warm checkpoint payload/backing files. They do not start a VMM, touch a quarantine, infer executor death, or release CP reservations. Linux-root execution evidence and final source-review status must be recorded separately from compilation and native structural tests.

The `d004b33` Linux-root fixture run passed after the nested-lock correction, but review found that its synthetic layout omitted real runtime staging binaries/kernel/initrd and publication provenance. The follow-up fixture creates those exact pinned files and uses the actual checkpoint publisher to generate provenance, with missing/corrupted artifact and substituted-provenance rejection cases. Final execution and review of that follow-up remain required; the earlier pass does not qualify the corrected layout.
