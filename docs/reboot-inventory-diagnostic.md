# Read-only retained-root diagnostic

`reboot-inventory-inspect` invokes only `InspectRecoveryInventory`. It creates no manager, directory, journal, authorization, registration or resource-release receipt. A successful summary means the supplied inventory was observed under the reader contract; it is not proof that the request inputs were authenticated, that retirement is authorized, or that a host is ready.

Build the exact reviewed revision with `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o <private-output>/reboot-inventory-inspect ./cmd/reboot-inventory-inspect`. Record source and binary SHA256. Run as root with `--request /root/<private-directory>/request.json --request-sha256 <exact-byte-sha256> --deadline 120s`. The deadline must be 1s through10m. The executable exits after its deadline, even if a filesystem syscall has not returned. It does not clean up or mutate the retained root.

The request is at most8MiB, root-owned0600, a regular file with one link, beneath root-owned non-writable ancestors. Paths are opened component-by-component without following symlinks. Unknown and duplicate JSON fields (including case aliases), trailing data and excessive nesting refuse. Protect the output privately: it contains relative filesystem locations and hashes, but never journal payloads, command text, guest output, credentials or a full graph. Exit0 reports `observed` with graph hash and counts; exit1 reports refusal; exit124 reports deadline. Generic OS errors are not printed. A typed walker refusal identifies the validated relative path where an unsupported object/family was encountered; it does not authorize skipping that object.

## Trusted input extraction for the retained lab root

The controller must read the original work configuration and original database using existing protected credentials. Do not print DSNs, invent claims from fleet filenames, substitute the current boot generation, or construct a new fleet manager. Use a read-only repeatable-read transaction and the original exact schema selected from the protected original server configuration. Parameterize the node ID; do not interpolate a schema name unless independently validated and quoted.

For the currently identified retained root, the controller has independently located:

- Node ID `102ed06a15ebc0b99cf381f5daaf4998` and old boot `21f9e184-bbac-457d-8893-eab53fb82bc2`.
- Root `/var/lib/agents-cloud/runs/managed-service-split-442922f5ee3c/runtime` and work `/opt/agents-cloud-lab/service-split-442922f5ee3c`.
- Original profile `/var/lib/agents-cloud/runs/managed-service-split-442922f5ee3c/profile.json`, SHA256 `4323445fac70c7fcec664c19064e9458ac5719226eb8bcee9cd5d66bd16f8037`.
- Original preflight `<work>/preflight.json`, SHA256 `0ce34d90e0b2dabc41edbeb2f4d73a211de17674a5b6a80d7e0ac981e226c096`.
- Original helper capacity: UID/GID base200000, vCPUs2, memory3072MiB, disk45056MiB. Qualification reserve1/1536/6144 is separate and must not be added to these fleet limits.

These are extraction pins, not results of running this diagnostic. Reverify them before creating the request. Preserve original failure/result bytes and all holds.

Use these read-only queries to retain the complete relevant CP evidence privately:

```sql
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SELECT id, project_id, operation_id, current_operation_id,
       node_id, node_generation_sha256
FROM machines WHERE node_id = $1 ORDER BY id;
SELECT i.operation_id, i.machine_id, i.previous_operation_id,
       i.node_generation_sha256, i.admission_result
FROM machine_incarnations i WHERE i.node_id = $1
ORDER BY i.machine_id, i.generation;
SELECT id, node_id, generation_sha256, receipt_sha256, receipt,
       accepted_at, retired_at
FROM node_qualifications
WHERE node_id = $1 AND accepted_at IS NOT NULL ORDER BY epoch;
SELECT id, project_id, machine_id, node_id, state,
       suspend_command, suspend_receipt, resume_command, resume_receipt,
       collect_command, collect_receipt
FROM machine_checkpoints WHERE node_id = $1 ORDER BY id;
COMMIT;
```

For this ordinary/restart/warm-only reader, derive `Owners` from each machine's original `operation_id`, `project_id`, and `id`, then cross-check all retained checkpoint commands' disk-owner bindings and incarnation lineage. A conflicting or additional owner must be explained by original CP records, not silently added from disk. Do not omit another project or peer machine. Unsupported cold/import/recovery owners remain refusal cases.

`OldGeneration` must be the exact original CP-accepted qualification receipt's `host_generation`, with its original generation hash, boot, workspace identity, profile, artifacts and helper digest verified against the retained original admission/qualification evidence. Multiple accepted renewals may agree exactly; conflicting candidates require investigation. Do not derive a base generation by rewriting an owner or lane generation. If the accepted receipt is lane-specific, stop pending a reviewed relationship contract; locating a hypothetical base observation alone cannot resolve the warm-source generation binding described below.

`FleetProfile` is the exact pinned original profile, and `FleetLimits` come from the original installed helper configuration/apply-plan, not current capacity. The reader checks their hash and all derived owner-profile bindings. `Root` is a captured read-only descriptor of the explicit allowed parent plus each descendant directory: no-follow FD metadata supplies device/inode/UID/GID/mode and filesystem type; the root inode/device/type must equal the original trusted generation. Ancestor observations are observational inputs, not a signed root registration. Preserve the mixed root:GID0 and helper-child:GID61002 identities exactly.

Serialize the resulting `RecoveryInventoryRequest` using its Go field names (`NodeID`, `Root`, `FleetProfile`, `FleetLimits`, `OldGeneration`, `Owners`), protect it, and pin its exact bytes. Store extraction-source hashes separately. Run only after independent controller review confirms inputs and that the retained root is inactive. No unsigned input should ever be reused as a retirement grant.

## Remaining actual-layout gate

The prior quarantine metadata scan stopped at depth4. Jailed API/vsock socket inodes occur deeper and are not supported by the current regular-file reader. An `unsafe_object` refusal at an exact socket path is a useful diagnostic, not evidence that the socket is live/dead or permission to unlink it. Do not skip sockets to obtain an apparently complete graph. A future explicit nonregular context descriptor would need its own ownership/path/inode binding and review. The diagnostic deliberately retains that refusal today.

## Verification and actual input boundary

Source `54baa7c` passed the three command tests under actual Linux root: strict schema/duplicate rejection, bounded sanitized output, and protected request-file handling. Its first socket test failed because the synthetic fixture had not populated its owner list. Test-only correction `6a55a1e9f2803a3d28a2c4e251b8528731d55ab1` populated the real owner fixture; `TestRebootInventoryDiagnosticSocketRefusal` then passed under Linux root. The corrected host test binary SHA256 is `1abf59e4097e18dfe44d61a829a0f8ac4664e693f30037910186234d728838bb`. Native structural race tests passed (1.694s); Linux vet and static builds passed. Both actual test runs preserved existing containers and removed only their owned test container. The initial fixture failure remains retained evidence, not a passing run.

The controller's subsequent read-only repeatable-read extraction found2machines,32incarnations,30checkpoints and4accepted qualifications. All accepted qualifications bind the qualification directory inode137292502; the fleet runtime root is inode201929170 on device64784. Their profile hashes also differ. This confirms an input representation/trust gap, not an inventory failure or permission to rewrite the qualification generation. No diagnostic has been invoked against the actual quarantine. Review an explicit relationship contract before producing an admissible request; a separately recovered base observation would not alone resolve the warm-source binding. All holds remain retained.

Source tracing also exposes a structural conflict in the current reader: its entry validation requires `OldGeneration` to bind the fleet-base profile/workspace, while warm suspend validation requires the persisted CP-qualified `Source.NodeGenerationSHA256` to equal that same generation hash. The helper's generation closure observes `qualificationProfile` after `EnableQualificationLane`, so the public endpoint and runtime grants bind the lane. `PersistentOwnership` preserves boot/process/disk/cgroup identities, not a separate full base HostGeneration. A hypothetical recovered base observation therefore would not alone resolve the warm-source hash constraint. The next reviewed contract change must separate the exact accepted qualified generation from the explicit fleet-base profile/root descriptor and bind their legitimate relationship; this diagnostic does not perform that change or rewrite historical generations.

### Explicit relationship follow-up

The version2 contract in [reboot-qualified-generation.md](reboot-qualified-generation.md) addresses the structural conflict described above. Supply `Version: 2` and `GenerationWorkspaceRole: "qualification_lane"` with the original accepted `OldGeneration` unchanged. The inspector binds it to the captured qualification directory and exact forward lane profile; the fleet base remains separate observed context. Earlier paragraphs describe why a version1 request cannot inspect this actual lane-qualified root. Actual invocation remains a controller-owned gate after exact source review and tests.
