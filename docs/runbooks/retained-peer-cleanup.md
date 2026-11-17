# Selected reconciliation of a retained normal stop

This source increment addresses the peer from the failed d03d network run. The
protected local export records start `5a393fc9b4f83e409cb76a8d6f4d8746` for peer
`ac4d3f74aff48610f2f5efedbc2646d6` as stopped at
`2026-11-17T09:41:05.944211678Z`, with `CleanupVerified=true` and no `Shutdown`
field. Those bytes prove a historical normal stop, not a requested guest shutdown
or a newly performed recovery. No remote state changed for this implementation.

## Existing authority and exact selected delivery

The existing authenticated operator `vmctl user stop` API admits a real stop
operation if none exists. Retain its actual operation ID. The node reports the
original helper status through `ObserveRuntime`, then completes that same stop
through `CompleteStop`. Both APIs already support a historical normal status
with `Shutdown=nil`; no guest-shutdown evidence is added. The existing operator
`vmctl user delete` subsequently admits the deletion and retains a distinct ID.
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
credentials and explicit historical helper identity. Wrapper selector registration
is a separate operator-tooling step; these CLI additions do not themselves
change an installed service. Normal admission must remain closed.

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
