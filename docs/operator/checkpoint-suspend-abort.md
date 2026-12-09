# Aborting a failed suspend (CKP-105 S4)

Status: DRAFT. Source on `codex/network-retention-integration`. Design:
[post-Pause recovery](../design/checkpoint-post-pause-recovery.md) §4 and
§10.6. Register: [CKP-105](../security/findings-register.md#ckp-105).

**The abort is off by default and must stay off in production until the S0(a)
real-Firecracker check has run in a lab window.** The helper's abort removes
the snapshot files a failed `PUT /snapshot/create` left behind and then
resumes the paused guest. It is safe only if Firecracker v1.16.0 serves one
API request at a time, so that an answered `Inspect` proves the cut snapshot
create has finished and cannot re-create its files after they were removed.
That is inferred from the Firecracker source, not documented, and the S0
real-Firecracker test (`testdata/firecracker-api-serialization.json`,
design §10.1) has not run yet. Enable the abort only on a lab installation
until that evidence exists, and again only after any Firecracker upgrade has
been re-pinned.

## What it does

A suspend that fails after the helper's durable suspend intent can never be
retried: the guest stays paused (or running but fenced) and every hold stays
(alert `AgentsCloudCheckpointSuspendUnsettled`). Since slice S2 the node asks
the helper for a read-only probe. When the probe finds the exact live owner
and no publication trace (`running_unpublished` or `paused_unpublished`), a
**project writer** (owner, admin or operator of the project; never a viewer,
and never a platform administrator who is not a member; owner decision Q1)
may abort the suspend:

```sh
shapebox user checkpoint-suspend-abort --project <project> --machine <machine> --request <name>
```

or **Cancel failed suspend and resume** in the web UI (`POST
/v1/projects/{p}/machines/{m}/checkpoint-suspend-abort` with an idempotency
`key`). The same key replays the admission; the request name in `shapebox`
keeps the key across retries.

The control plane writes the operation `machine.checkpoint.suspend_abort`,
the audit event `checkpoint.suspend.abort`, and an abort command that embeds
the observation, and moves the checkpoint to `suspend_aborting`. The node
asks for a grant of scope `linux_checkpoint_suspend_abort` (at most 30 s,
bound to the command, the node, the suspend's node generation and the abort
operation) and calls the helper, which removes the residue by identity,
resumes the guest in the same process, syncs its clock and writes a receipt.
On the receipt, in one transaction:

- the checkpoint becomes `suspend_aborted` (terminal) and its checkpoint
  reservation is released, with the proof kind `checkpoint_suspend_abort`;
- the **suspend** operation becomes `failed` with a tenant-visible reason:
  `reason` `suspend_aborted`, the failure `stage` and `class`, whether the
  guest was paused, an upper bound of the pause in seconds and the clock sync
  outcome (owner decision Q2). It names no host detail;
- the abort operation becomes `succeeded`, and the node's completion is a
  second `checkpoint.suspend.abort` audit event;
- the machine becomes desired and observed `running`. Its machine reservation
  stays.

The control plane never suspends again by itself: the tenant re-issues the
suspend if they still want a checkpoint (owner decision Q5).

## Enabling it (lab only, see above)

1. Upgrade the control plane (migration `0094`, [upgrade](upgrade.md)), then
   the node agents. A node advertises the heartbeat capability
   `checkpoint_suspend_abort` once its agent has the delivery and a helper
   socket; the helper needs the S3 routes `checkpoints/suspend-abort` and
   `checkpoints/suspend-abort-lookup`.
2. Set `"checkpoint_suspend_abort": true` in the control-plane configuration
   and restart it.

With the key absent or `false`:

- admission answers `409` `{"error":"conflict","reason":"suspend_abort_disabled"}`
  and writes nothing;
- no abort grant is signed (same reason) and `checkpoints/next` does not hand
  out an admitted abort. An abort admitted before the operator turned the key
  off stays `suspend_aborting` with every hold until it is turned on again;
  a receipt or refusal the node already holds is still accepted.

## Refusals

| Answer | Meaning |
| --- | --- |
| `403 unauthorized` | not a writer of the project, or not this project's machine |
| `409 conflict`, reason `suspend_abort_disabled` | the key is off |
| `409 conflict`, reason `suspend_abort_node_unsupported` | the machine's node agent does not advertise `checkpoint_suspend_abort` |
| `409 conflict`, reason `suspend_abort_observation_expired` | the abortable observation is older than five minutes; the node probes again within about 30 s |
| `409 conflict` | no `suspending` checkpoint with a recorded failure and an abortable observation; the machine is no longer the suspend's source or no longer desired `suspended`; a stop is pending; a hold is gone; the node is revoked (CKP-104) or reports another node generation (a reboot or helper restart ends the abort's authority); a reboot fence; or an abort is already admitted |

## The held outcome

The helper may refuse the admitted abort with a final, typed answer:
`owner_lost` (the owner was lost after the probe, for example a helper
restart), `publication_traced`, or `observation_stale` (the residue or the
runtime changed after the probe). The node reports it; the checkpoint becomes
`suspend_recovery_required`, the machine `recovery_required`, the abort
operation `failed` with the class, and every hold and the suspend operation
stay as they were. See the runbook entry
[AgentsCloudCheckpointSuspendRecoveryRequired](../runbooks/alerts.md#agentscloudcheckpointsuspendrecoveryrequired).
An unanswered Firecracker call (`undecided`) and any other error are retried
with a fresh grant.

A held abort has no product exit yet: the checkpoint keeps the abortable
observation it was admitted on, so the node does not probe it again and the
R4 residue disposal (slice S5b) does not take it. An admitted abort whose node
is revoked, reboots or restarts its helper before the abort settles stays
`suspend_aborting` the same way (alert
[AgentsCloudCheckpointSuspendAbortStuck](../runbooks/alerts.md#agentscloudcheckpointsuspendabortstuck)).
Both hold every reservation until a later slice or an installation teardown.

## Competing actions

While the checkpoint is `suspend_aborting`, a delete, checkpoint delete, stop
or new suspend of the machine is refused. Node revocation is gated by the
held checkpoint reservation (CKP-104 option B); after a revoke the abort can
no longer complete. After the abort the machine is an ordinary running
machine: stop, delete and suspend work as usual.

## Rollback

An older control plane cannot start against migration `0094`. An older node
agent does not advertise the capability, so nothing is admitted for its
machines. An older helper refuses the settled abort records in its journal
(slice S3); downgrade only after the abort is settled and the owner deleted.
