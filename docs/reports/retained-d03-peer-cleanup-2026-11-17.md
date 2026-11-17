# Retained d03: peer reconciliation, typed deletion and final verification

This continues the [retained d03 recovery record](retained-d03-recovery-preparation-2026-11-17.md)
for the failed d03d network run. The original run is still failed after 12 recorded
cycles; nothing here restarts, reuses or reclassifies it. The selected peer's
retained normal stop was reconciled and the peer then went through typed deletion.
After that, the CP holds no machine or checkpoint reservations. The restricted
recovery control plane is stopped. Installation teardown and witness retirement
are **not** done (see [Boundary](#boundary-and-what-remains)), so the fixed
installation is not yet reusable for M3.

All lab actions used the established path: strict SSH to the parent, `virsh domuuid`
pinned to lab02 `cb9d447f-5fc1-4e42-9358-4db0d7925d83`, then QGA `guest-exec`. Each
step first re-verified boot `d7a1d856-0f6c-4926-9782-064907e41b68`. It also checked the
pinned binary/wrapper hashes, helper PID 19789, restricted CP PID 19833, a stopped
node (MainPID 0) and the replacement node certificate (`32c4a87e…`, valid until
16:17:06 UTC).

## Selected peer stop reconciliation

Before admission, gate QGA23036 verified the peer's protected terminal bytes:
`stopped.json` `814f9dff…` and fleet record `3135f225…`. It found no runtime-UID
process, no holder of the peer workspace lock and no `persistent-recovery` history.
This is the normal-stop path, not owner-loss recovery. In the same step, the existing
authenticated operator `vmctl user stop` admitted stop `cefba441c6f4af934eca236a37ccd697`
at 15:53:13.388 UTC, bound to original start `5a393fc9b4f83e409cb76a8d6f4d8746` and command
`64b5978f02251d7d20c733cc9a20271b45054f0a2e90e6cd4065984085b9ad4e`.

QGA23057 delivered only `retained-stop-reconcile` with those three selectors, using
the reviewed private-executable wrapper (`2d7a5aaf…`) in new work directory
`peer-stop-delivery-1`. The CLI exited 0, and the wrapper receipt records
`restored_stopped` with the node left stopped. The node reported the helper's existing
terminal status and sent no stop signal. The CP stop completion at 15:53:29.884 UTC
records `observed_state=stopped`, `compute_released=true` and `reservations_held=true`.
The reported status keeps the original `stopped_at` 09:41:05.944211678 UTC with
`cleanup_verified=true` and no shutdown object. No guest-shutdown claim is added.

## Typed peer deletion

QGA23247 confirmed CP stop status `succeeded`, then admitted deletion
`e5d11ca4939d0ce70a07ead7243cdf00` at 15:54:04.781 UTC with the same original
operation and command binding. QGA23274 delivered only `retained-delete-deliver` with
those selectors in new work directory `peer-delete-delivery-1`. The CLI exited 0 and
the wrapper restored the node stopped. The helper's `persistent_linux_delete` receipt
records deletion at 15:54:13.540712622 UTC with `runtime_stopped`, `disks_removed`,
the original operation/command and profile `7a37298b…`. The node reports
`resources_released=true`, completed at 15:54:13.587 UTC.

Two earlier delete-admission attempts, QGA23213 and QGA23230, failed inside the
operator's read-only pre-check before any mutation. The first omitted `--project` from
the operation query; the second read a lowercase `status` key instead of `Status`.
Neither created the admission directory nor contacted the deletion route. Both are
retained as verifier errors.

## Independent verification

QGA23432 was read-only.

- CP stop and delete operations are both `succeeded`.
- Both machines are `deleted`, with 0 unreleased checkpoint holds and all 13 checkpoints `retired`.
- Primary `0a509735…` has a fully released reservation.
- Peer `ac4d3f74…` has `released_at` and `compute_released_at` set. `disk_released_at` stays
  null by design: ordinary typed deletion sets only those two fields
  (`internal/machines/deletion.go`, `UPDATE machine_reservations SET released_at…`).
- The only non-terminal CP operation is the original failed resume
  `b06461c93e1c8b27d5e69da2dc46b7c3`, still `pending`. It remains historical failure
  evidence and is not converted to success or never-launched retirement.
- No runtime UID 200000–200099 processes, no network namespaces, links only `lo` and
  `enp1s0`, and no nftables or iptables rules.

One check in that verifier, `pgrep -f firecracker|jailer`, matched the verifier's own
command text (PID 23432). That is a verifier self-match, not a VMM; QGA23480 repeated
the check using `/proc/<pid>/exe`.

QGA23480 (15:58:27 UTC; read-only for CP and runtime state) exported the typed receipts from CP storage. They
went into the protected, root-owned 0600 file `private/final-typed-receipts-1/receipts.json`:
SHA-256 `ce4c1483c4b2e0247a154db5f1b95f92efb1a9b66d0113ff9391180998fb7cdb`, 14,526 bytes.

- The complete `OrdinaryResumeCleanupResult` text hashes to `3ef946b5c52aeb1912d20b0cd44645c7ff3d0f302566c1cca7cc1b5bdb06ed3f`.
- The peer `DeleteReceipt` hashes to `1715d1ca0573333f93c8753d34762cc1efffc67270650988f730319da3fa6e45`.

These are the receipt inputs the [failed-d03 witness collector](../runbooks/failed-d03-witness-retirement.md)
needs. They are not a terminal-evidence output.

The same observation found the following:

| Area | Observation |
| --- | --- |
| CP holds | 0 unreleased machine reservations, 0 unreleased checkpoint reservations, 0 non-deleted machines |
| Runtime payload | Fleet holds only 1,908,204 bytes of JSON history; no disk/memory files; peer and primary owner directories retain journals/tombstones |
| Owned processes | Only recovery helper 19789 and restricted CP 19833 (both root, pinned `/opt/agents-cloud-lab/recovery-a0432516-20261117/bin`). The separate lab02 local object store (PID 1011, UID 61003) is a lab prerequisite and was left untouched |
| Units | Node inactive/dead, no drop-ins; helper active (recovery unit); network oneshot active/exited (original PID 4439 run, not re-executed) |
| Installation | `/etc/agents-cloud-services`, `/opt/agents-cloud-services`, `/var/lib/agents-cloud/service-agent`, `/var/lib/agents-cloud/service-install`, the run directory, the work directory, the three unit files and account/group 61002 all remain |
| Forwarding | `ip_forward=1`; `service-network/d7a1d856…/` holds `intent.json` and `complete.json` with no rollback marker |
| Consumed tickets | Two redeemed 300-second recovery-ticket files remain in node state |

## Restricted control plane stopped

The [historical recovery server procedure](../runbooks/historical-recovery-server.md)
says to stop the owned restricted CP after the selected work. QGA23509 first verified
PID 19833's executable hash `6a500c2c…` and its `--historical-recovery` flag, then
stopped only `ac-d03-recovery-cp-a0432516.service`. Afterwards, PID 19833 was absent,
the transient unit was `not-found`, its cgroup was gone and nothing listened on
127.0.0.1:40133. The helper (19789) and stopped node were unchanged. PostgreSQL and
the CP schema `node_smoke_614ebe8acf34` remain intact. The verified rollback dump
`attempt-2/schema.dump` is still retained.

## Parent preservation

The scoped parent observations were taken at 15:57:55 and 15:59:20 UTC (final file
SHA-256 `381aea2d51f358cc5525c92b3422f5ca9bb0dc54880e04dd726b255e6a8d350c`). They
match the 13:16 and 13:23 recovery-start observations on running containers,
running services, normalized IPv4/IPv6 firewall hash and the quarantined lab01 UUID.

Against the 08:15 pre-run baseline, two fields differ: one unrelated container,
`buildx_buildkit_crowdarc-lab0`, was added, and the firewall hash changed. Both changes
first appear between the 09:44:48 post-failure observation and the 13:16:40
pre-recovery observation. They were already present before any recovery session.
Recovery actions only used read-only `virsh` and QGA on lab02; the cause of the
parent-side change is not established here. This is not a full application-health
assessment.

## Boundary and what remains

Typed terminal recovery of the failed resume (not resume acceptance), failed-copy disposal, full source cleanup and
peer stop/deletion are complete and receipt-verified. Accounting is fully released.
Not done:

1. **Installation teardown.** No reviewed teardown procedure exists for this retained
   installation. The fixture's own cleanup branch belongs to the failed run and must
   not be rerun. The [e604 precedent](../retained-e604-archive-recovery.md) used a
   one-run, allowlisted plan/apply tool. Teardown needs an equivalent reviewed tool or
   procedure that does the following:
   - Stops recovery helper 19789 and proves its descendants absent.
   - Restores (`27e54106…`) or removes the helper unit.
   - Runs the typed forwarding rollback, `vmctl node network-recover --config
     /etc/agents-cloud-services/network.json`. It requires node/helper inactive and the
     **same boot** `d7a1d856…`, and runs the runtime drain verifier, including the
     PR #307 ordinary-cleanup history adapter. A reboot first would leave forwarding
     outside this rollback contract.
   - Archives and then removes the units, the global service paths, node state
     (including the two consumed ticket files), the install journal, runtime fleet
     history, the work directory and account 61002.

   The coordinator must also decide how evidence is retained: archive location, the
   CP schema (keep or drop) and the network oneshot.
2. **Witness retirement.** It requires `services_absent`, `install_paths_absent`,
   `account_absent` and `forwarding_removed`, so it is blocked on item 1. It also needs
   a fresh endpoint observation and root execution on the endpoint. The original
   witness, failed report `8a17711d…` and consumed journal are unchanged.
3. The node certificate expires 16:17:06 UTC. No further node mTLS delivery is needed
   for cleanup; teardown does not use it.

Private operator evidence is under `agents-cloud-network-run-d03ddde7/`:

- `labop-peer-stop-admission-20261117-1`
- `labop-peer-stop-delivery-20261117-1`
- `labop-peer-delete-admission-20261117-{1,2,3}`
- `labop-peer-delete-delivery-20261117-1`
- `labop-peer-verified-20261117-1`
- `labop-final-verify-20261117-1`
- `labop-cp-stop-20261117-1`
- `labop-parent-after-peer-20261117.json`
- `labop-parent-final-20261117.json`

Lab-side work directories are under `/opt/agents-cloud-lab/recovery-a0432516-20261117/private/`.
