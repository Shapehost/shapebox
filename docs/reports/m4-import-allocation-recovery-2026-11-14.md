# Publication import allocation recovery — 14 November 2026

Status: bounded allocation-stage recovery passed focused Linux tests, all 24 guest-reset cases, and installed-helper managed restore run `service-split-a056c964f1b3` in 1961.561389 seconds with cleanup. All 604 live source hashes matched before and after; current parent containers/services/firewall were unchanged. Earlier admission-journal recovery, physical power loss, independent-host/storage qualification and full M0–M7 remain open.

This increment addresses publication restore allocation after durable import intent. Previously, a crash could leave a named root or data disk before its ownership record became durable. Recovery and abort correctly refused to adopt or delete those uncertain files, but the import could remain stranded with reservations held.

Delivery: [PR #75](https://github.com/ccycv/agents-cloud/pull/75). Product and cleanup revisions are reviewed separately above; final documentation/evidence review and merge status are recorded on the PR.

## Implementation guarantees

The helper allocates both disks as unnamed files on the destination filesystem. It sizes them, assigns the intended runtime ownership and mode, fsyncs them, and records their exact device/inode/size bindings. Before linking either disk into the jail, it atomically publishes and fsyncs an immutable allocation intent. The intent also binds the command digest, destination directory identity, runtime UID/GID, and expected logical disk digests.

The helper then links each unnamed inode to its fixed role basename without replacing an existing entry and fsyncs the jail directory. Only after both disks are present with the recorded identities does it atomically publish the final pair ownership record and allocation completion marker. The new allocation journals themselves use unnamed-file publication so a process failure during JSON writing does not expose a partial named record.

Replay validates journal continuity, destination directory identity, allowed entries, and exact file type, ownership, mode, link count, size, device and inode. A complete linked pair can finish ownership promotion without truncating either disk. An incomplete, exactly owned attempt can remove its partial files, fsync their removal, and persist an immutable retirement marker before starting another attempt. Unknown, substituted, extra, symlinked or hardlinked files are rejected. Disk reconstruction and full-pair integrity verification still precede prepared state and guest startup; allocation alone proves neither restored content nor readiness.

Abort uses the durable allocation intent when the final pair ownership record is absent. It removes only the exact owned partial pair, retaining the existing closing-tombstone and receipt protocol. A retired or complete allocation with a missing final seal permits only proven empty-directory cleanup; materialized files remain protected. Source snapshots, remote objects, and remote publication charges are not disposed of by allocation recovery. Control-plane reservations and import references remain governed by the existing exact runtime-success, verified deletion, or helper-abort receipt paths.

## Focused validation

The isolated-VM rerun produced these results:

| Validation | Result |
| --- | --- |
| XFS allocation race matrix | Passed, 4.978 seconds |
| Hostruntime publication regression | Passed, 6.865 seconds |
| Local helper checks | Passed, 1.157 seconds |
| Node client checks | Passed, 9.637 seconds |

The [focused output](evidence/m4-import-allocation-recovery-2026-11-14/focused-tests.log) covers product revision `2d8574c6dbd0dfa2168007bef3b4116231561dbe`. Tests ran as root inside the exact VM with Go 1.27.3, one build worker, and a fresh private `0700` subdirectory on the actual XFS data mount:

```sh
go test -p 1 -race -v -count=1 -timeout=5m ./internal/hostruntime -run TestPublicationAllocation
go test -p 1 -race -count=1 -timeout=5m ./internal/hostruntime ./internal/localhelper ./internal/nodeclient -run 'Publication|FleetCloseWaitsForImportSeal'
go test -p 1 -c -o /opt/agents-cloud-lab/allocation-hostruntime.test ./internal/hostruntime
```

The allocation fixture root was supplied through test-only `AGENTS_CLOUD_ALLOCATION_TEST_ROOT`. The opt-in VM-reset test skips in ordinary test runs. An initial invocation against shared `runs` was rejected by its private-directory guard; that directory's permissions were left unchanged. The later post-reset rerun also passed (5.164/7.138/1.170/9.527 seconds); its first binary rebuild rejected the retained non-object output file. The invalid binary was renamed before rebuilding and syncing the valid test executable.

Affected `go vet` checks and Linux product builds passed, as did the Darwin ARM64 CLI build and 25 local Python publication fixture tests. The guest-agent hash stayed `d6f4b1735d1d56fcf7bcbf7f27933ad42cf3ce0e2384e23e4cee65e72a5a974e`. All 604 implementation/harness hashes matched the lab source before actual acceptance.

An earlier regression in empty-unsealed abort handling was corrected before this rerun. Read-only review of the corrected path found no remaining blocker: it first validates the recorded destination directory and every remaining entry, accepts absence only when the directory is empty, and fsyncs that directory. It does not treat a missing final seal as permission to delete materialized files.

## Filesystem and service prerequisites

The bounded QGA-root probe passed on the nominated VM's XFS filesystem with kernel `6.8.0-149`. It exercised unnamed creation, ownership assignment to UID 200999, file fsync, direct `linkat` with `AT_EMPTY_PATH`, same-inode verification after linking, directory fsync, and unlink cleanup. This is root-process filesystem evidence; it is not proof that the installed helper service has the same capabilities or mount context.

The service harness now captures the actual helper's UID, effective and bounding capability masks, seccomp state, mount namespace, and kernel. Managed restore requires the direct unnamed-link capability, and the intended installed-helper acceptance must exercise the real production allocation path. No privilege expansion is part of this increment. Root UID, an XFS label, or a successful probe in a different process context is not sufficient evidence by itself.

## Retained failed fixture attempt

The first abrupt-reset attempt reached `tmp-root-synced` but could not run recovery: the freshly built test executable had not been synced and returned as zeroed data after reboot. No recovery pass is credited. Its checkpoint `allocation-reset-acaf58f97aac` and failed executable were retained for diagnosis. The executable was rebuilt, the setup was explicitly synced, and a fresh matrix was started. The reset coordinator now persists captured readiness locally and requires the explicit recovery output marker plus receipt. The [failed-attempt log](evidence/m4-import-allocation-recovery-2026-11-14/invalid-reset-fixture.log) remains separate from corrected results.

Product commit `2d8574c6dbd0dfa2168007bef3b4116231561dbe` received a completed source review with no blocking findings. The later harness-only cleanup fix `4165a3a4c02529f2becb031472ef11c5c3622552` also passed review and all four focused tests on macOS and Linux (Linux: 0.002 seconds in a separate test directory). The live acceptance below is separately attributed to its tested revision.

## Post-reset service attempt

Actual run `service-split-d5014f6911e4` failed qualification before product-machine creation in 158.796585 seconds. The resets cleared the VM's volatile prerequisites: IPv4 forwarding was `0` and `/run/netns` was absent. Its [original result](evidence/m4-import-allocation-recovery-2026-11-14/failed-service-result.json) remains failed with cleanup false; this is not an allocation acceptance result. The actual helper capability/mount context was captured, but no restore occurred.

The cleanup harness also treated the absent namespace directory as an error and retained its runtime fixture. Separate maintenance verified that no runtime journals or Firecracker/jailer/node processes remained, then removed only the exact owned failed fixture. The [maintenance record](evidence/m4-import-allocation-recovery-2026-11-14/failed-service-maintenance.log) does not rewrite the original outcome. The lab's namespace directory and IPv4 forwarding prerequisite were restored inside the isolated VM before retry. No parent application, firewall, or forwarding setting was changed. A transfer of the cleanup patch hit the SSH argument-size limit before writing; the retry therefore ran the unchanged `2d8574c` harness and product, with all 604 original hashes reverified. The new cleanup patch is separately tested and is not claimed as exercised by that live run.

## Actual acceptance

The corrected [24-reset matrix](evidence/m4-import-allocation-recovery-2026-11-14/reset-results.json) passed all nine allocation and three cleanup boundaries, each with resume and abort. Every receipt confirms a changed guest boot ID and successful owned fixture removal. Test executable SHA-256: `76d3b53575e5989790e2b5a880f9f2e2dfa596a13691b1d8bda5cca25ee8ba60`. The lab PostgreSQL and local object-store services were restored active afterward.

Installed-helper run [service-split-a056c964f1b3](evidence/m4-import-allocation-recovery-2026-11-14/actual-result.json) passed in **1961.561389 seconds**, with **65 completed guest commands** and cleanup verified. The normal API flow published the paired 3 GiB snapshot, deleted the original source, local snapshot and earlier local fork, then imported machine `c00fb56b55fcc07ca0de8cb3f34e8710`. Full content reconstruction, fresh OS/SSH identity before guest-agent startup, captured data, stable cold restart without reimport, deletion, reservation/reference release, and unchanged peer behavior passed.

Publication `48ac2e9534224c3efe4a52e32f5a5725` used manifest `e3daec271c1166cca8398540f950d931c7f55709d8ae1e060b75c3c948adcbd9`. Its 3072 MiB remote charge remained held through restore. Separate disposable-fixture reconstruction verified full disk hashes and deleted exactly 41 known objects before explicit fixture charge release. This is not product retention or garbage collection.

The live run used reviewed product/harness `2d8574c`; [all 604 hashes](evidence/m4-import-allocation-recovery-2026-11-14/source-after.json) stayed unchanged and matched the lab. The later cleanup-only patch `4165a3a` was separately reviewed and tested on macOS/Linux, then copied to the idle lab source after the run; [all 605 delivery hashes](evidence/m4-import-allocation-recovery-2026-11-14/delivery-source.json) match. No claim is made that the live run exercised that later error-path patch.

Current parent container identities, running service names and normalized firewall hash are equal in [before](evidence/m4-import-allocation-recovery-2026-11-14/parent-before.json) and [after](evidence/m4-import-allocation-recovery-2026-11-14/parent-after.json) observations. Historical discrepancies in the inventory remain separate and were not remediated. The live fixture also verified its VM networking baseline was preserved.

Process termination leaves the kernel and page cache alive. A hard VM reset exercises a different failure boundary, but still depends on the hypervisor and host storage stack. Neither result establishes physical-host power-loss durability.

## Installed-helper allocation observation

The corrected live run `service-split-a056c964f1b3` completed local publication, then deleted the original source and local fork before admitting publication restore operation `03ece886516478a653979a8b63284739`. Its reservation remained held while receiving.

The [allocation observation](evidence/m4-import-allocation-recovery-2026-11-14/live-allocation.json) verifies equal immutable intent/completion records and exact ownership of the 2 GiB root and 1 GiB data files: XFS device 64784, inodes 50655322/50655324, UID/GID 200003, mode 0600 and one link each. Command SHA-256 is `98664c1d3a87a10cf5da5492286c39a64685e99b7bb91a0fb730dfc80039df58`.

The performing helper was PID 2253 with start ticks 41401, matching the separately captured [service context](evidence/m4-import-allocation-recovery-2026-11-14/live-helper-context.json). Its executable hash matches the reviewed binary and its effective capability mask contains `CAP_DAC_READ_SEARCH`. This establishes allocation through the installed helper on the actual filesystem. At capture, import was still receiving: these metadata bindings do not establish complete restored content, successful boot, or lifecycle cleanup. The subsequent final result above separately establishes complete reconstruction, boot, cold restart and cleanup.

## Reproducing the bounded reset test

Use only the authorized isolated VM, with no live product guests. Stop its local object-store and PostgreSQL fixture services cleanly before resetting; restore their prior active states afterward. Build the opt-in hostruntime test binary, sync the executable and setup artifacts, and verify that the binary lists `TestPublicationAllocationVMResetCheckpoint` before beginning. No production binary has a fault-injection environment switch.

For each case choose a fresh 12-character lowercase hexadecimal token and set the test-only variables:

```text
AGENTS_CLOUD_ALLOCATION_RESET_ACTION=prepare
AGENTS_CLOUD_ALLOCATION_RESET_DIRECTORY=/var/lib/agents-cloud/runs/allocation-reset-<token>
AGENTS_CLOUD_ALLOCATION_RESET_BOUNDARY=<boundary>
AGENTS_CLOUD_ALLOCATION_RESET_RECOVERY=resume|abort
```

Run the test binary with `-test.run '^TestPublicationAllocationVMResetCheckpoint$' -test.v -test.timeout 30m`. Redirect its output to `/run` tmpfs. Capture the complete `/run/agents-cloud-allocation-reset/<token>.ready` JSON outside the VM and verify its directory, boundary, recovery choice, PID, and boot ID. The parent executor must recheck the exact VM UUID before `virsh reset agents-cloud-m0-01`; never reset the parent or another guest.

After the guest agent returns, invoke the same test with `ACTION=recover` and `AGENTS_CLOUD_ALLOCATION_RESET_READY_B64` containing the captured JSON encoded as unpadded URL-safe base64. Require both `ALLOCATION_VM_RESET_RECOVERED` output and the retained `receipt.json`. Do not fabricate readiness after a lost capture or count a zero exit status without the receipt. The harness validates a changed boot ID, reconstructs and seals the pair or verifies exact abort/replay, and removes only its fixture subtree. It retains checkpoint and receipt files.

Tested boundaries: `tmp-root-synced`, `tmp-data-synced`, `attempt-durable`, `root-linked`, `root-link-durable`, `data-linked`, `data-link-durable`, `ownership-durable`, `complete-durable`, `root-unlinked`, `data-unlinked`, and `attempt-retired`. Both resume and abort passed at each boundary. This is 12 resume and 12 abort cases, not physical power-loss qualification.

## Remaining limits and milestone scope

Allocation attempts are bounded at **16**. Exhaustion fails closed with ownership evidence and reservations retained; it does not silently discard history or broaden cleanup.

The new atomic allocation journals do not automatically qualify interruption while writing earlier import or restore intent journals. Claims must identify the tested durable-intent boundary rather than describe every possible import crash point as recovered.

Physical power-loss behavior, storage-controller persistence, independent-provider qualification, and restore on a second qualified host with the source host unavailable remain separate gates. This local increment does not establish off-host durability, remote retention/garbage collection, compression qualification, live/application-consistent capture, or RAM/session restore. The original M0–M7 requirements remain intact.

## Next bounded work

Atomically publish the earlier fleet reservation, import intent, and restore intent records for publication-import admission. Their existing writer can expose partial JSON before a crash; malformed legacy records must remain held. This next increment should preserve JSON identities and test real interruption around each link/sync boundary, same-command replay, stable UID/reservation accounting, and exact abort. Prepared-state receipt publication is a subsequent boundary. Full generation-validation performance should be measured before optimization; no metadata-only cache is accepted as equivalent integrity proof.
