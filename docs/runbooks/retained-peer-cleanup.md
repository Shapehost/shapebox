# Selected reconciliation of a retained normal stop

This source increment addresses the peer from the failed d03d network run. The
protected local export records start `5a393fc9b4f83e409cb76a8d6f4d8746` for peer
`ac4d3f74aff48610f2f5efedbc2646d6` as stopped at
`2026-11-17T09:41:05.944211678Z`, with `CleanupVerified=true` and no `Shutdown`
field. Those bytes prove a historical normal stop, not a requested guest shutdown
or a newly performed recovery. No remote state changed for this implementation.

## Existing authority and exact selected delivery

The existing authenticated operator `shapebox user stop` API admits a real stop
operation if none exists. Retain its actual operation ID. The node reports the
original helper status through `ObserveRuntime`, then completes that same stop
through `CompleteStop`. Both APIs already support a historical normal status
with `Shutdown=nil`; no guest-shutdown evidence is added. The existing operator
`shapebox user delete` subsequently admits the deletion and retains a distinct ID.
No SQL, invented IDs, owner-loss recovery or ordinary polling is needed.

```sh
node-agent retained-stop-reconcile \
  --config /absolute/protected/original-node.json \
  --operation ACTUAL_ORIGINAL_START_ID \
  --command-sha256 ACTUAL_ORIGINAL_COMMAND_HASH \
  --admission ACTUAL_CP_STOP_ID

node-agent retained-delete-deliver \
  --config /absolute/protected/original-node.json \
  --operation ACTUAL_ORIGINAL_START_ID \
  --command-sha256 ACTUAL_ORIGINAL_COMMAND_HASH \
  --admission ACTUAL_CP_DELETE_ID
```

Both commands open only the original installed identity. They require the exact
durable assignment and receipt. Stop reconciliation checks the selected CP
desired-state/stop binding, reads the helper's existing normal terminal, then
uses the existing durable report/stop outboxes. It installs no stop signal,
enrollment, qualification or ordinary reconciliation callback. An acknowledgment
loss replays the same saved receipt. Deletion checks the exact admitted delete ID
and uses the existing signed deletion capability, intent-before-helper journal,
root tombstone and receipt-before-ack semantics. A different admission is refused.

Use a reviewed stopped-node service delivery wrapper with the original installed
credentials and explicit historical helper identity. The stopped-node wrapper accepts these two selectors with exactly `operation`,
`command_sha256` and `admission`; extra selectors are refused. These additions
do not themselves change an installed service. Normal admission must remain closed.

## Protected helper scope

The new historical routes are only `retained-stopped` and `retained-delete` under
`/v1/linux-runtime/`. They bind the original command, trusted node and exact
configured historical generation. Delete additionally verifies the existing
signed delete scope, original operation/hash, deletion ID and live expiry.

The backend selects one original unaliased fleet owner, refusing restored owners,
checkpoint graphs and registered runtime managers. It derives the owner profile,
UID/GID and network mode from the immutable fleet record. The fleet record's
base profile hash and the derived owner's runtime profile hash have separate
comparisons. Lookup creates no owner directory or background manager.

Under the existing workspace/lifecycle lock it checks the original normal status,
prepared/launched records, runtime shape, UID/GID and current host boot. Any
occupant of an original helper/VMM PID, any runtime-UID process, or surviving
named cgroup/network namespace refuses the operation. A `persistent-recovery`
directory refuses the path: owner-loss-generated terminals are a different
contract. Original `Shutdown` remains unchanged, including absence.

Selected deletion holds that workspace lock continuously from these checks into
the existing deletion implementation. Its original intent/tombstone replay and
symlink/unknown-tree refusals remain intact. Stop reporting retains reservations;
only accepted typed deletion completion can release this peer's resources.
Failed managed-resume disposal and predecessor/source cleanup remain independent.

## Local validation

Focused native tests pass for mTLS selected stop reporting, original status
preservation, lost acknowledgment replay, exact admission refusal, durable delete
intent/receipt ordering, signed helper authority/historical-generation refusal
and CLI rejection of normal lifecycle flags. The native helper checks invoke the
HTTP handler with synthetic signed commands; they are not an installed service
or new Unix-socket acceptance claim.

Actual Linux protected-filesystem tests pass for original normal-stop lookup,
selected deletion/tombstone replay, wrong UID/boot/profile, live PID, owner-loss
history and missing-owner refusal. Lookup preserves original bytes and does not
recreate the missing directory or register a manager. Five existing ordinary
deletion regression tests also pass. These fixtures use synthetic protected
records and actual local process/filesystem observations, not a running microVM.

```sh
go test ./internal/nodeclient ./internal/localhelper ./cmd/node-agent -run 'Test(Retained|DeletionDurable|DeletionLost|RuntimeReportsPersist)' -count=1 -v
go test -c ./internal/hostruntime -o retained-peer-hostruntime.test
# Isolated Linux runner, no network, read-only root, private /run:
# -test.run 'TestRetainedPeerExactReadAndDeletion|TestPersistentDelete' -test.v
```

Raw private logs in `ordinary-recovery-delivery-tests-20261117`:

- `retained-peer-linux.log`: `191b0b65efa45f57204791e118c20feadbdf634792e62bd92728ac779a6da603`
- `retained-peer-native.log`: `613820faff253ced3163cc0c5c1107e6b6b3d20f66ce395cfeb608136adca776`

No CP admission, installed replay, physical deletion, accounting release or full
lab cleanup is credited. These remain receipt-backed deployment gates.

## Stopped-node wrapper validation

The wrapper's two new selector cases passed 14 adapter tests. An additional
actual-systemd test ran both commands as UID/GID61002, read the original systemd
credential and bound state, verified the exact admission argument, and left the
node stopped with unchanged helper identity/unit bytes. It passed in 1.117s in a
fresh local ARM64 container using pinned image
`sha256:9bd26ad900bb5e0f4dee75839e957a89ae89c2b7ab1e76050e559790e946b948`.
The container had no network, host mounts or KVM, private cgroups, 1 CPU, 512 MiB
and 128 PIDs; privileged mode and /run propagation were confined to that fixture.
Its removal is recorded. This is synthetic service-delivery proof, not execution
of product cleanup. The first attempt failed before tests because a transitive
Python source module was missing; that failed log and removed-container receipt
remain preserved.

Final ownership reads use existing descriptor-pinned readers and additionally
refuse a writable ownership directory. The eight-case protected Linux test and
five existing deletion regressions passed after that refinement.

Private final log hashes:

- `retained-peer-linux-final.log`: `52f7b35677e09104dfc317122b453710e4cc91343ca211a2b2123086484cd8c5`
- `systemd-final.log`: `4121de6bb23dc774e57a0eb3edc6bce3ceaffa342e2823f6b6b0b2da45832305`

## Installed execution on retained d03, 17 November 2026

This section records the first installed use of the procedure above. The
existing operator `shapebox user stop` admitted stop
`cefba441c6f4af934eca236a37ccd697` for peer `ac4d3f74…`, bound to original
start `5a393fc9…` and command `64b5978f…`. Running
`retained-stop-reconcile` through the private-executable stopped-node wrapper
exited 0. It reported the protected normal-stop receipt unchanged (original
`stopped_at` 09:41:05.944211678 UTC, `cleanup_verified=true`, no shutdown object)
without any stop signal. Compute was released and the disk reservation was kept.

`shapebox user delete` then admitted `e5d11ca4939d0ce70a07ead7243cdf00`, and
`retained-delete-deliver` exited 0. The `persistent_linux_delete` receipt shows
the runtime stopped and disks removed. CP stop and delete are both `succeeded`.
Typed deletion sets `released_at` and `compute_released_at`, leaving
`disk_released_at` null by design. Both times the node stayed stopped.

A correct operator query adds `--project` to `shapebox user operation` and reads the
capitalized `Status` field. Two pre-check errors of that kind were refused before
any mutation. Evidence and limits:
[peer cleanup report](../reports/retained-d03-peer-cleanup-2026-11-17.md).
