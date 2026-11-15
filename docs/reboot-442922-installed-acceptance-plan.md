# Original 442922 retained-root installation and acceptance plan

Status: prepared locally against exact source `99afc43509af4edb009e984350424dc6a884afea` (PR #186 merged into draft core #166). No installation, schema migration, certificate recovery, root registration or retirement has been executed by this plan. Core #166 remains unaccepted. The separate retained `e604b665fb5a` installation and consumed network witness are outside this plan's authority; do not reboot the VM, replace shared services, reset the witness or run blanket cleanup.

## Immutable local delivery

Directory: `/Users/cristian/.local/share/agents-cloud-recovery-acceptance-99afc43-uso9e1g3`. It contains the exact Git source archive and extracted source, four rebuilt static Linux amd64 executables, `build-receipt.json`, and a non-executable `acceptance-plan.json` whose unresolved inputs are explicitly null. No credential or live configuration was copied into it.

| Artifact | SHA256 |
| --- | --- |
| `source.tar.gz` | `029ed2d31269ae2054237b9175004de5d5963a7d75349c825576bb1864069034` |
| `bin/node-agent` | `daaf6f996b61648f0705a006557b02ed762baae62d0f78fa50def8bd2c584a49` |
| `bin/vmctl` | `21c7d6656d730ebb289bc4f11f1cd2a1d86945752b601b237ad1a9a9a485fbd2` |
| `bin/control-plane` | `de5c15172377d3423f7a82055e90e47dd589d0c1a6e2cad10b44c0a51214c4a7` |
| `bin/reboot-inventory-inspect` | `c9e13d5e82045eaf80060f40de57f7f539bd5525c194b546115f232948b192f5` |

Build: `GOMAXPROCS=2 GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath`, each command built from the extracted archive; all builds exited 0. ELF architecture, absence of an interpreter and embedded Go build settings were verified independently. These are build receipts, not installed binary observations.

## Historical facts to reverify

| Binding | Retained evidence |
| --- | --- |
| Original run | `service-split-442922f5ee3c` |
| Retained runtime root | `/var/lib/agents-cloud/runs/managed-service-split-442922f5ee3c/runtime` |
| Retained work | `/opt/agents-cloud-lab/service-split-442922f5ee3c` |
| Original NodeID expected from coordinator history | `102ed06a15ebc0b99cf381f5daaf4998`; must match original CP and identity state |
| Original accepted generation | `765587d820d2e2fc7df696baeacd5f5f9b68ea87f38ec7a5fcf5f2449ec4665f` |
| Original boot | `21f9e184-bbac-457d-8893-eab53fb82bc2` |
| Root versus qualification lane | device 64784; base inode 201929170; qualified-lane inode 137292502; do not substitute one for the other |
| Pinned read-only request | `e2eac8d478f3308362641d98a732c81753f9dd0759a7afd0568d98edc6201e28` |
| Last observed graph | `9717c38622325a84e4c7a6864b2e9abb9d171aba91dcc8955800aa97640d0e0f`, 1,234 nodes, two owners |
| Historical protected DB snapshot | `177947ea5277077537e847f7e647555a501b0b8362545987fc5aad11fbc56ebf`; retain it and take a new verified backup before migration |

The accepted generation is version 2 with `qualification_lane` provenance. Use the exact existing request and full CP closure; never reconstruct a convenient generation or rewrite accepted qualifications. The latest read-only inventory took 34.66947063 seconds, so the old `reboot-retire` command is unsuitable. Use only the staged `reboot-retire-prepared` path after its prerequisites pass.

## Read-only prerequisite capture

The coordinator first verifies the parent target and VM UUID through its existing connection configuration, then captures current parent containers/services/firewall and the lab's boot, filesystem UUID, mounts, free bytes, active processes, units, sockets and cgroup ownership. The historical VM UUID is `7d884427-4524-4109-a73b-fc847229a72d`; it is a comparison input, not proof of current targeting.

Identify the original quarantine manifest and its exact nine moved installation entries. Record paths, owners, modes, device/inode and hashes without printing file contents. Find the preserved original CP configuration, DSN/schema selector, original node `identity.json` directory, CA/certificate files and signer configuration. Never read private key bytes into logs or repository artifacts. Inspect only public certificate fingerprint/serial/validity and non-secret NodeID metadata; match them to original `node_certificates` rows and original `nodes.id`. Certificate rotation was observed during the historical run, so an older certificate file is not automatically the active one.

Using a read-only transaction against the verified original schema, capture row counts and canonical public bindings for: node identity/certificate status; accepted qualifications; both owners' machines and incarnations; machine and checkpoint reservations; checkpoint manifests; pending operations, exec/file records, transfers and ancillary sessions. Include existing recovery registrations/retirements only if migration 47 is already present. Compare this complete closure with the pinned request and graph. Preserve the original project/machine/operation IDs. Do not derive ownership from filesystem location alone.

Inspect actual service ownership before selecting any installation path. The existing installer uses fixed global service names and configuration paths; a fresh `service-apply` would collide with another retained installation and is **not** the procedure for recovering the original quarantined node. The original schema and identity must never be recreated through bootstrap, reenrollment, a new reserved NodeID or a fresh lab harness.

## Missing inputs that prevent an executable installation plan

The following have not been verified in this local task and remain null in `acceptance-plan.json`:

- Original CP schema name and protected server-config/DSN location, its currently active migration version, certificate CA and execution-signer configuration.
- Original node configuration and identity-state locations after quarantine, active certificate fingerprint/expiry, and the authorized user-session configuration for the original project operator and administrator.
- Full original owner/project IDs, exact allowed-parent/root descriptor and protected pinned request pathname. Hashes above do not supply these missing paths.
- Current ownership of the global node/helper services and UID/GID 61002, including whether `e604b665fb5a` still owns them.
- A reviewed dedicated helper unit/socket/profile/preflight configuration, its cgroup delegation and actual effective capability set.
- A verified external registry directory/device/inode and a scoped installation/rollback manifest that cannot touch another retained installation.

An expired or retired certificate is a prerequisite failure. Investigate the existing same-NodeID certificate-recovery workflow using the preserved original identity; do not delete `identity.json`, change its NodeID, create a replacement enrollment or silently reuse another run's certificate. No certificate action is included in this document.

## Scoped installation to make concrete after inspection

Stage the four pinned binaries in a new recovery-only release directory. Preserve all existing binaries and unit/configuration hashes. Back up the original CP schema/data, verify the backup independently, and apply the reviewed canonical migration sequence through 47 to that original schema. Do not create a new schema or manually patch rows to make closure pass. The staged CP must use the original CA and signing identity; any necessary signer recovery is separate reviewed work. Use a separately verified listener rather than taking a port from another running CP.

The recovery helper needs current-generation observation on an operational workspace distinct from the retained old-boot root. Pointing ordinary helper startup at the retained root risks refusal or adoption attempts. Prepare a dedicated protected empty observation workspace and unit/cgroup, with pinned current profile/artifacts and preflight configuration. Bind the helper's runtime trust to the original NodeID and the original CP execution public key. Use a dedicated socket and explicit allowed caller UID; the matching node recovery config changes only the endpoint/helper socket as needed and retains the original existing identity directory and CA pins. Do not launch the normal node reconciler, automatic qualification, smoke workload or fleet admission for this recovery session.

This dedicated arrangement must be rendered into actual unit/configuration files and reviewed against the live ownership inventory before execution. The current code supports explicit helper configuration and direct recovery CLI calls, but this document deliberately does not invent unit ownership, cgroup paths, account assignments or credential destinations that have not been verified.

Pre-provision a root-owned external registry with the helper's configured group (the standard split helper uses 61002) and mode 0700. It must be outside every exact allowed-parent subtree, with distinct device/inode identity and no overlap/bind alias. Record and pin `state_directory_identity`. Keep the allowed-parent list equal to reviewed descriptor boundaries; never broaden it to `/` or `/var/lib` to bypass refusal. Verify `CAP_DAC_READ_SEARCH`, `O_TMPFILE`, exclusive `linkat(AT_EMPTY_PATH)` and file/directory fsync on a separately owned disposable probe on the actual registry mount. Native container results do not prove the installed mount or unit capabilities.

After helper startup, compare its executable, config hashes, peer UID, socket ownership, cgroup, generation and registry identity against the reviewed installation manifest. Health alone is insufficient. Keep the original quarantine and every retained artifact unchanged.

## Register and execute one selected owner

All paths and IDs below are coordinator-filled protected inputs, not an executable script. Each command uses the pinned release above. Use separate private mode0600 output files and retain exit codes/hashes; do not print registration graphs or private state in chat.

1. `node-agent reboot-observe --config <original-identity recovery config>` captures the current helper generation. Verify the current boot differs from the original boot while machine identity and architecture match.
2. Run `reboot-inventory-inspect --request <original pinned request> --request-sha256 e2eac8d478f3308362641d98a732c81753f9dd0759a7afd0568d98edc6201e28 --deadline 120s --current-observation <protected observation> --current-observation-sha256 <observation hash> --registration-id <new fixed ID> --registration-output <new private file> --graph-output <new private file>`. Exclusive output paths must be outside the retained root. Verify the current graph and full CP closure, not merely node count. Registration export expires after ten minutes.
3. Administrator: `vmctl user recovery-root-register --origin <original CP origin> --state-dir <existing admin state> --ca-file <original pinned CA> --request <fixed register key> --input <registration file> --input-sha256 <artifact hash>`.
4. Original node: `node-agent reboot-confirm --config <original-identity recovery config> --registration <ID> --registration-sha256 <registration envelope hash>`. Immediately use the original project's authorized operator: `vmctl user reboot-retire --origin <original CP origin> --state-dir <existing operator state> --ca-file <original pinned CA> --request <fixed retirement key> --project <original project> --machine <one selected original machine> --registration <ID> --acknowledge-process-loss`. Confirmation must be less than 30 seconds old at admission.
5. Capture the committed fence/epoch and verify ordinary grants are refused. Execute exactly the returned operation: `node-agent reboot-retire-prepared --config <original-identity recovery config> --operation <immutable operation>`. The helper has at most 120 seconds to inventory and a bounded 30-second ready window; mutation requires a fresh grant capped at 30 seconds. Capture preparation/commit wall times without logging the transient readiness nonce. A CLI exit or lost response alone is not a release receipt.
6. Retrieve `node-agent reboot-receipt --config <original-identity recovery config> --operation <same operation>`. Compare exact receipt/command/journal hashes. Confirm CP observed state `reboot_retired`, desired state `reboot_fenced`, selected compute release provenance, unchanged selected disk/logical/checkpoint holds and unchanged unselected owner's holds/state. Compare retained content and object identity hashes; inventory excludes mutable access times from stability comparison.
7. Only after the first owner's evidence passes, repeat with a separately admitted operation for the second owner. Original full-root closure remains mandatory. If registration expires, use the documented registration/supersession rules rather than editing timestamps or removing journals.

## Failure and rollback boundaries

Before admission, an installation failure permits stopping only the newly owned recovery unit/process and reverting only its manifest-listed configuration changes; retain the original CP backup and migration evidence. Do not roll the live schema backwards automatically. After admission, CP fences and holds are durable obligations. After any journal publication, external registry contents are evidence and must never be deleted as rollback. If final completion is uncertain, query the committed historical receipt first and use exact-operation replay or explicit predecessor-bound supersession. A replacement helper process cannot adopt a prepared session; it must re-inventory under a new preparation.

The final acceptance report must compare current parent baseline and all preexisting quarantine identities, record both owners separately, and report remaining disk/checkpoint/logical holds. This slice releases compute only. It does not collect retained storage, restart old RAM, restore a machine, or establish zero owned debt.
