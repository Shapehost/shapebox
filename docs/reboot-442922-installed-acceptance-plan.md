# Original 442922 retained-root installation and acceptance plan

Status: prepared locally against exact source `99afc43509af4edb009e984350424dc6a884afea` (PR #186 merged into draft core #166). The initial plan did not execute infrastructure changes. The coordinator subsequently completed original-schema migration and same-node certificate recovery as recorded in the dated execution update below; registration and retirement are not established by that evidence. Core #166 remains unaccepted. The separate retained `e604b665fb5a` installation and consumed network witness are outside this plan's authority; do not reboot the VM, replace shared services, reset the witness or run blanket cleanup.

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
- A reviewed recovery configuration for the exact standard helper unit, separate socket/profile/preflight configuration, cgroup delegation and actual effective capability set; see the amendment below.
- A verified external registry directory/device/inode and a scoped installation/rollback manifest that cannot touch another retained installation.

An expired certificate blocks normal node authentication. The verified original certificate is expired but still active in the original schema, making the existing same-NodeID recovery workflow below applicable once its remaining prerequisites pass. A retired or revoked identity does not meet that workflow. Never delete `identity.json`, replace its NodeID, reenroll or reuse another run's certificate.

## Scoped installation to make concrete after inspection

Stage the four pinned binaries in a new recovery-only release directory. Preserve all existing binaries and unit/configuration hashes. Back up the original CP schema/data, verify the backup independently, and apply the reviewed canonical migration sequence through 47 to that original schema. Do not create a new schema or manually patch rows to make closure pass. The staged CP must use the original CA and signing identity; any necessary signer recovery is separate reviewed work. Preserve the exact original origin: `nodeclient.Open` compares persisted `ServerURL`, server CA hash and node CA hash. Verify the original listener is vacant and serve that original origin with the original trusted certificates; an arbitrary replacement port is not compatible.

The recovery helper needs current-generation observation on a fresh protected workspace distinct from the retained old-boot root. The current implementation requires the exact unit `agents-cloud-helper.service` and cgroup `/sys/fs/cgroup/system.slice/agents-cloud-helper.service`. A renamed dedicated unit is incompatible. Wait for reviewed archival of e604, then independently verify that the standard unit, cgroup, installation paths and processes are vacant. Use a separately owned recovery configuration, socket, workspace and release under that exact unit. Do not run fresh `service-apply` over a retained installation.

The node recovery configuration must point to a reviewed protected copy of the complete original identity state, with unchanged NodeID, exact server URL and CA content pins. Never point it at the now-reused `/var/lib/agents-cloud/service-agent`, and do not mutate the quarantined original. Do not start a normal reconciler, qualification, smoke workload or fleet admission. Concrete fields and certificate recovery are specified in the amendment below.

Pre-provision a root-owned external registry with the helper's configured group (the standard split helper uses 61002) and mode 0700. It must be outside every exact allowed-parent subtree, with distinct device/inode identity and no overlap/bind alias. Record and pin `state_directory_identity`. Keep the allowed-parent list equal to reviewed descriptor boundaries; never broaden it to `/` or `/var/lib` to bypass refusal. Verify `CAP_DAC_READ_SEARCH`, `O_TMPFILE`, exclusive `linkat(AT_EMPTY_PATH)` and file/directory fsync on a separately owned disposable probe on the actual registry mount. Native container results do not prove the installed mount or unit capabilities.

After helper startup, compare its executable, config hashes, peer UID, socket ownership, cgroup, generation and registry identity against the reviewed installation manifest. Health alone is insufficient. Keep the original quarantine and every retained artifact unchanged.

## Register and execute one selected owner

All paths and IDs below are coordinator-filled protected inputs, not an executable script. Each command uses the pinned release above. Use separate private mode 0600 output files and retain exit codes/hashes; do not print registration graphs or private state in chat.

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

## Verified prerequisites and configuration amendment

This amendment is a local source review against `99afc43509af4edb009e984350424dc6a884afea`; the following live observations were supplied by the coordinator, not repeated by this agent. The sanitized receipt is `/Users/cristian/.local/share/agents-cloud-tools/original-442-prerequisites-20261115.json`. Values are observation-time facts, not continuing authorization.

- Original work is `/opt/agents-cloud-lab/service-split-442922f5ee3c`; protected `database.url` selects localhost PostgreSQL database `agents_cloud_test`, schema `node_smoke_ee8578f36d99`, migration version 43. `node_certificate_recoveries` already exists from migration 41. Validate all existing migration checksums before applying canonical 44–47; no new schema or manual row repair.
- Preserved original identity is `/var/lib/agents-cloud/quarantine/service-split-442922f5ee3c/var/lib/agents-cloud/service-agent/identity.json`, UID 61002, mode 0600, NodeID `102ed06a15ebc0b99cf381f5daaf4998`. Its active expired leaf fingerprint is `6c670b66f183edee52d95af1a1f12adec9dd2d22fc1b945e2400a7ebb74e9db1`, expiry `2026-11-15T12:56:21Z`; the predecessor is retired and must not be selected.
- Original issuer CA at `<original-work>/issuer/ca.pem` matches the identity pin, PEM SHA-256 `713d1ae2b568b3d5d31f7cb8794b0be18487c3f481fa4491e8d907d540c66af4`, expires `2027-11-15T11:10:54Z`. Original server TLS PEM at `<original-work>/tls.pem` matches the persisted server trust hash, SHA-256 `1ddd79f774851d500b05cf73142c8c180935fc2897fff2a28fe6b5d8e8a515f1`, expires `2026-11-16T11:10:54Z`. Original external origin matches persisted `server_url`; configured listener `127.0.0.1:53553` was vacant. Recheck TLS hostname/validity and listener ownership at startup; never disable verification.
- The protected original candidate-user-state session was verified against the original database as an enabled platform administrator with an unrevoked session, expiry `2026-11-15T23:12:40.245412Z`. Recheck before ticket issuance; expiry needs ordinary authorized login, not a bypass. Keep all session material private.
- Coordinator-created backup `/opt/agents-cloud-lab/recovery-442-prepared-99afc435/original-schema.dump` is 905,263 bytes, SHA-256 `7026abf716746f9c2bbea8659122b2c1679fd80b0e2a5676e0a656b44aa8501a`, mode 0600 inside a 0700 directory. Schema-selected custom dump includes data; listing yielded 453 entries and full decode passed. No restore test was performed. Because `--no-owner --no-acl` was used, separately preserve role/grant metadata and do not recreate the schema. Four exact 99af binaries were staged and hash-verified by the coordinator; no execution is established by staging.

### Same-node expired-certificate recovery

After e604 archival and ownership verification, create a manifest-listed private recovery state directory owned by the existing node caller UID 61002. Copy the complete original state under an exclusive source/destination handling procedure; inventory filenames, modes, hashes and progress/rotation journals before and after, without logging secrets. Preserve the quarantined original unchanged. Point protected recovery `node.json` at this copy and set `expected_node_id` to the original ID. Preserve `server_url` exactly and preserve CA bytes; resolve their files to protected existing or manifest-copied paths. Recovery helpers are not needed to prepare/redeem the certificate.

The following are command templates, not an executable script: uppercase values must be filled from verified protected configuration. Run node commands as the state owner, and the user command as the verified user-profile owner. Issue the ticket into a new private directory; transfer it only through a reviewed protected file operation to the node caller if ownership differs. Do not put the token on the command line or in logs.

```sh
NODE_AGENT certificate-recovery-prepare --config RECOVERY_NODE_CONFIG
VMCTL user certificate-recovery-ticket --origin ORIGINAL_ORIGIN \
  --state-dir ORIGINAL_ADMIN_STATE --ca-file ORIGINAL_SERVER_CA \
  --node 102ed06a15ebc0b99cf381f5daaf4998 \
  --prior-fingerprint 6c670b66f183edee52d95af1a1f12adec9dd2d22fc1b945e2400a7ebb74e9db1 \
  --csr-sha256 PREPARED_CSR_SHA256 --request UNIQUE_REVIEWED_REQUEST \
  --ttl-seconds 300 --output NEW_PROTECTED_TICKET_FILE
NODE_AGENT certificate-recovery-redeem --config RECOVERY_NODE_CONFIG \
  --ticket-file NODE_READABLE_PROTECTED_TICKET_FILE
```

`OpenCertificateRecovery` requires an existing protected identity. Preparation validates the expired leaf signature at its historical validity time against the currently valid pinned issuer, exact node SPIFFE identity and matching old key; it generates a new pending key/CSR while preserving NodeID and progress. Use the returned `csr_sha256` verbatim. Ticket issuance requires an enabled administrator and an expired still-active current fingerprint. Redemption uses pinned server TLS and the one-use ticket/CSR, without presenting an expired client certificate; normal TLS verification stays enabled.

Successful redemption retains the same node/pool and progress, retires old active/overlap certificates, installs the new certificate, supersedes unacknowledged rotation receipts, clears current `qualification_id`/`qualification_valid_until` and increments `qualification_epoch`. Capture these expected changes explicitly; historical qualification and reservation records must remain. Do not autoqualify to repair the cleared pointer. Verify the new public certificate and same NodeID against CP rows and verify preserved state/hold closure before reboot registration. A lost ticket-issuance reply cannot reveal its token again: use an explicit fresh request/output after reconciling metadata. A lost redemption reply supports exact ticket/CSR replay only while its replacement certificate remains current and valid; never regenerate pending CSR to retry.

### Exact helper configuration and remaining render gate

Render and review actual files before installation. This is not authority to run an arbitrary unit or overwrite standard installation state.

| Configuration | Required value or constraint |
| --- | --- |
| Unit | Exact `agents-cloud-helper.service`; root, group 61002; `Type=notify`, `NotifyAccess=main`, `Delegate=cpu memory pids`, `UMask=0077`; reviewed release `node-agent helper --config ...` invocation. Verify current CLI invocation and all effective capabilities before starting. |
| Cgroup | Exact `/sys/fs/cgroup/system.slice/agents-cloud-helper.service`; helper must be its MainPID and enter `supervisor`; only reviewed supervisor/smoke/persistent children, no foreign processes. |
| Helper socket | Separate protected parent, absolute clean path at most 100 characters; explicit `allowed_uid: 61002`, `socket_gid: 61002`. |
| Runtime trust | Original NodeID and original CP execution verification key; do not substitute TLS certificate keys. |
| Observation profile | Fresh protected workspace below verified preflight `data_dir` on its actual writable XFS mount, no nested/bind mount; exact cgroup root above, reviewed existing runtime UID/GID and pinned Firecracker/jailer/kernel/rootfs artifacts. Never use retained runtime root as startup workspace. |
| Preflight | Actual XFS data mount and hash-pinned artifacts; explicit positive memory/disk requirements; no service enable/install side effects. |
| Recovery registry | Precreated root-private external directory, mode 0700, actual device/inode in `state_directory_identity`; disjoint from all retained allowed parents, including bind aliases. |
| Allowed parents | Exact boundaries from verified pinned historical request, no widening. |
| Fleet options | Omit `runtime_capacity`, `resource_policy`, `qualification_reserve` for this single-manager recovery-only configuration; no normal reconciler or fleet startup. |

`delegatedAuthority` checks the exact unit through `systemctl show`, its MainPID, controllers and current cgroup. Startup moves the helper to the supervisor subgroup. Renaming only the service or changing only the profile cgroup therefore fails. `ValidateRuntimeWorkspace` also rejects nested/bind mounts even when device numbers match. Validate actual registry publication capability (`CAP_DAC_READ_SEARCH`, `O_TMPFILE`, exclusive link and fsync) with a separate disposable probe. Measure current-generation observation and final publication costs on the installed configuration: generation checks recur during commit and must fit the existing short grant. Do not lengthen the grant to compensate.

Still required before execution: completed e604 archive receipt and fresh vacancy checks; full original quarantine manifest and safe state-copy manifest; original execution signer/trust verification; exact historical request/owner boundaries; rendered CP/helper/node/profile/preflight/unit files; registry identity and mount capability probe; complete migration checksum audit and role metadata; current public TLS/session validity; current-generation and complete CP closure review. No schema mutation, certificate redemption, helper installation or retained-root retirement is claimed by this amendment.

## Coordinator execution update: 2026-11-15 22:41 UTC

The coordinator reports actual canonical migration through 47 in original schema `node_smoke_ee8578f36d99`, then successful same-NodeID certificate redemption. Sanitized evidence: `/Users/cristian/.local/share/agents-cloud-tools/original-442-certificate-recovery-result.json`; pre-migration metadata: `/Users/cristian/.local/share/agents-cloud-tools/original-442-pre-migration-metadata.json`. This agent reviewed the local evidence and source; remote execution belonged solely to the coordinator.

New active public certificate fingerprint is `b0333fdaec93156fa7341e1165a5346531ce09ce0121e2cf5afe2e21ecba85e6`, validity `2026-11-15T22:40:10Z` through `2026-11-15T23:41:10Z`; both predecessor certificates are retired. NodeID remains `102ed06a15ebc0b99cf381f5daaf4998`, current qualification pointers are null and qualification epoch is 2, as expected. The original quarantine's 446 entries retained their identities/hashes. The coordinator started only the owned transient CP service `agents-cloud-recovery-442-control.service` at the original origin. The evidence explicitly says helper not started and retirement not performed at its capture; later activity requires separate evidence.

The first attempted node invocation failed at `runuser` with permission denied before binary execution because `/var/lib/agents-cloud` is root-only mode 0700. No CSR/state changes resulted. That failed attempt and initial copy remain evidence. The correction preserves data-mount permissions and places node-only files under `/var/lib/agents-cloud-node-recovery-442`: root-owned parent mode 0710/group 61002, complete copied identity subtree owned 61002/mode 0700, node-readable exact CA copies and node.json under `config`, and verified node-agent copy under `bin`. The node JSON is owned 61002/mode 0600; group-readable mode0640 would fail preflight. Registry and fresh observation remain root-only beneath `/var/lib/agents-cloud/recovery-442922` on XFS. No quarantine file was edited.

Final corrected local renderings are `/Users/cristian/.local/share/agents-cloud-recovery-442-config-templates-99afc435/node-rootfs-layout/node.json` (SHA-256 `5040e5d7806f66bf353d65060f4a087ccd4763519866484d6ee9bc9635bed856`) and sibling `preflight.json` (SHA-256 `bba339f6998da1bb50942b2e1faa75909e8195c6bb334d7ab948b30eced87c19`). These supersede earlier node paths without overwriting earlier receipts. Preflight retains original 1 GiB memory / 4 GiB disk thresholds, pins the exact 99af helper executable and points to the corrected node configuration. Profile artifacts were independently checked by the coordinator, all six hashes matching; receipt `/Users/cristian/.local/share/agents-cloud-tools/original-442-artifact-verification.json`. These checks do not establish final-grant timing or retirement acceptance.

### Next source-bound registration and selection sequence

Do not start until reviewed helper configuration, actual registry identity and current-generation timing checks pass. The following templates preserve original identity; uppercase arguments require exact observed values. Node commands run as UID 61002 with `/var/lib/agents-cloud-node-recovery-442/config/node.json`; operator commands use the appropriate existing private user profile and pinned server CA.

1. `node-agent reboot-observe --config NODE_CONFIG` returns current helper observation under a 40-second CLI budget. Record measured elapsed time and exact generation. Build `machines.RebootRegistration` with `registration` and `graph`, preserving the complete pinned original graph and root descriptor. For original442 use version 2 and `generation_workspace_role: qualification_lane`, original accepted generation and fresh current generation. Bind canonical hashes using source types, not ad hoc JSON serialization. Registration lifetime is at most 15 minutes; use current UTC times and a new canonical registration ID. Check `ValidFor(graph)` before submission.
2. `vmctl user recovery-root-register --origin https://127.0.0.1:53553 --state-dir ADMIN_STATE --ca-file SERVER_CA --request REGISTER_REQUEST --input REGISTRATION_JSON --input-sha256 FILE_SHA256`. Requires enabled platform administrator. The file must belong to the invoking user, be mode 0600, regular, single-link, stable while read and at most 16 MiB; preserve the exact input file SHA separately from the canonical registration SHA returned by CP. Registration verifies complete historical ownership closure but grants no execution authority.
3. `node-agent reboot-confirm --config NODE_CONFIG --registration REGISTRATION_ID --registration-sha256 CANONICAL_REGISTRATION_SHA256`. Only the original authenticated node can confirm with the matching current helper generation.
4. Within 30 seconds of confirmation, `vmctl user reboot-retire --origin https://127.0.0.1:53553 --state-dir OPERATOR_STATE --ca-file SERVER_CA --request MACHINE_REQUEST --project ORIGINAL_PROJECT --machine ORIGINAL_MACHINE --registration REGISTRATION_ID --acknowledge-process-loss`. The operator must have an existing owner/admin/operator membership in that exact project. Platform administrator status alone does not satisfy this membership check. Verify original machine/project bindings from the complete closure; do not choose by directory names. Admission durably fences the selected machine and does not release compute by itself.
5. Only after reviewed admission, `node-agent reboot-retire-prepared --config NODE_CONFIG --operation RETURNED_OPERATION_ID`. This has a 160-second overall budget and separates up-to-120-second locked preparation from a fresh at-most-30-second single-use mutation grant. Do not call the one-shot retirement path for this measured slow root. Verify typed CP completion, compute-only release and unchanged retained holds. For the other machine, reconfirm the same still-valid registration immediately before its separate operator admission, then execute its exact returned operation; never infer whole-root release from the first machine.

Accepted historical qualification validation queries `node_qualifications` by node, accepted generation hash and receipt, not the cleared current node qualification pointer. This supports the intended certificate recovery sequence without new qualification. If authority or execution expires, preserve all fences and journals and follow exact replay/supersession rules; do not reset identities, recreate schemas, delete journals or extend grant TTL. A session or certificate validity reported above must be freshly checked when its command is executed.

## First-owner completion and second-owner expiry boundary

Installed source remains `99afc43509af4edb009e984350424dc6a884afea`. The coordinator verified the active standard helper in its delegated supervisor cgroup with `CAP_DAC_READ_SEARCH`; current-generation observation passed. A fresh read-only inventory took 36.088 seconds and reproduced graph `9717c38622325a84e4c7a6864b2e9abb9d171aba91dcc8955800aa97640d0e0f`, 1,234 nodes and two owners. Registration `1ba58d0171673ca7730da265308a8202`, canonical SHA `5046fcd2901b73bb1019e2917b54b38a63a00c68d394831c60aea63996dfee7f`, was admitted through the normal administrator API. Local diagnostic receipt: `/Users/cristian/.local/share/agents-cloud-tools/recovery442-registration-inventory-qga.json`.

First selected machine `5343fe4e5fb2c4cdd83f3be582d5de50`, project `cb2ae18c583c0462d103fd0a9792a018`, completed operation `ed992082d308b92a9b586918e0ba14dd`. The installed staged CLI exited 0 after 46.565 seconds, with empty stderr; local receipt `/Users/cristian/.local/share/agents-cloud-tools/recovery442-first-retirement-qga.json`. The coordinator independently verified the durable CP result equals the CLI result, and only that owner’s 1 vCPU / 1,536 MiB compute was released. Both 6,144 MiB disk holds remain; all 30 checkpoint holds remain unchanged, with zero snapshot and publication holds. The other owner's entire reservation remained unchanged at this boundary. This establishes the first selected compute release, not whole-root cleanup or readiness.

The second owner was admitted as operation `280a48e3289007e9540db2ce6d367856`, fence epoch 2. Its staged command exited 1 after 38.057 seconds with `node agent failed: helper probe failed`, around registration expiry `2026-11-15T22:55:20.5387Z`. The coordinator verified the second machine remains `reboot_fenced` with all compute held. Preserve this failure and the external registry; do not rerun the expired operation.

Source tracing narrows the error without establishing its sole cause: `internal/localhelper/client.go` emits `helper probe failed` when `http.Client.Do` returns an error; an actual non-200 helper response instead produces `helper probe rejected`. `nodeclient.ExecutePreparedRebootRetirement` bounds the preparation request context by its signed expiry, and CP bounds that expiry by registration expiry. The preparation manager also caps its worker deadline and ready window by that expiry. The timing is consistent with deadline cancellation, but the installed flattened message discards the underlying transport error. No transport code change or unsupported assertion of exact failure cause is included.

Safe continuation requires fresh read-only observation/inventory and a new complete registration, preserving original node/root/old generation and full graph. The administrator registers a new ID and future bounded window, the original node confirms it, and the existing authorized operator submits `vmctl user reboot-retire` for the same failed second machine with the new registration and a new request key. There is no separate supersession CLI flag: CP automatically binds the prior incomplete operation and its command SHA, increments the monotonic fence epoch and marks the old row superseded transactionally. Before execution verify predecessor operation exactly `280a48e3289007e9540db2ce6d367856`, predecessor command SHA, new epoch greater than 2, old result still absent, old superseded timestamp set, and unchanged holds. Execute only the newly returned operation with `reboot-retire-prepared`. The completed first operation must not be readmitted or rerun.

The refreshed observation/inventory and second-owner completion subsequently succeeded as recorded below. Final graph and second denial observations are recorded below. Fresh registration should leave measured inventory/publication headroom; retain existing at-most-15-minute registration, 120-second preparation and 30-second mutation bounds. Preserve exact original-node authentication and current authorized operator session; expiration never authorizes a reset or bypass.

### Refreshed registration and second-owner completion

The coordinator reports fresh registration `fcd3f701fef4ce6ac97c39537ecf911e` with unchanged complete graph `9717c38622325a84e4c7a6864b2e9abb9d171aba91dcc8955800aa97640d0e0f`. New operation `e2c4dac97d5291e18282d95b56bff3fc` has fence epoch 3 and binds predecessor `280a48e3289007e9540db2ce6d367856`, command SHA `6be797cb21040045d8cc176c57d6c00e019afd7641ca02377a65d214975daf75`. Before executing, the coordinator verified the prior row had its superseded timestamp set, no result, and the exact original command. The failed epoch-2 attempt remains preserved and did not release compute.

The installed staged command for epoch 3 exited 0 in 44.284 seconds (QGA68142). Durable receipt retrieval succeeded (QGA68192). The independent comparison (QGA68228) verified both machines have desired state `reboot_fenced` and observed state `reboot_retired`; both durable CP results and reservation release receipts exactly match their respective CLI results. Aggregate released compute is 2 vCPUs / 3,072 MiB. The 12,288 MiB disk reservation remains held, all other reservation fields are unchanged, and storage tables match the original dump: 30 checkpoint holds, zero snapshot holds and zero publication holds. Coordinator verification artifact: `/opt/agents-cloud-lab/recovery-442-prepared-99afc435/both-retirements-verification.json`.

These are coordinator-reported actual installed execution and database comparison results, not tests run by this agent. Preserve intermediate read-only verifier failures separately: a parser failed to match an empty COPY section, and a query referenced a nonexistent column before retirement execution. These are operator verification issues, not demonstrated product failures, and do not replace the subsequent successful comparison evidence.

The coordinator subsequently completed both final observations. QGA68252 exited 0 with read-only inventory status `observed`, 1,234 nodes and two owners, graph SHA `9717c38622325a84e4c7a6864b2e9abb9d171aba91dcc8955800aa97640d0e0f` and graph-artifact SHA `d0e146c556a272643e7b7ce4ecec5df3f01a29638511cb723a0313e0f4c8a84b`; the parsed final graph equals the original graph exactly. The second owner's ordinary-exec probe (QGA68290) returned HTTP409 `conflict`, with zero rows for its request key both before and after; remote evidence is `second-fence-probe.json` under the recovery evidence directory. These observations establish retained-graph preservation and the tested ordinary-exec admission refusal after both selected compute releases. They do not authorize disk/checkpoint collection, root deletion, ordinary admission, automatic reconciliation, restart or readiness. No storage cleanup or whole-project readiness is claimed.
