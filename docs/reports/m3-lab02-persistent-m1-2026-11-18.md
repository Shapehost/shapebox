# Persistent M1 checks on the lab02 M3 installation

18 November 2026, 06:34–06:37 UTC, on the [installation that reached Ready](m3-lab02-install-2026-11-18.md).
Each outcome below is recorded separately.

Two of these checks ran **before** the step-3 workflow:

- replay of the same completed plan;
- restart of both sides.

They need neither the browser executor nor any new script: they are the product's
`service-apply` and plain `systemctl restart`. The workflow is blocked
([step-3 report](m3-lab02-step3-2026-11-18.md)).

Node revocation was **deliberately not run**. It must follow the workflow, so
that owned workloads, transfers and holds are settled first. It also ends this
installation's node identity, and identity must not be recreated.

## Outcomes

| Item | Outcome |
| --- | --- |
| Clean plan/apply without manual generated-config repair | **Pass** (step 2). `service-plan` and `service-apply` exited 0 on the tool-generated inputs: `SplitServicesRunning`, `replayed: false` |
| Replay of the same completed plan | **Pass**, no damage (see below) |
| Restart of both sides with identity and inventory rediscovery | **Pass for identity, with an empty inventory** (see the limits below). Rediscovery of a live machine is not shown and is still required |
| Node revocation after owned workloads, transfers and holds are settled | **Not run**, deferred until after step 3. Still not run after the step-3 failure (see below) |

## Replay of the same completed plan (06:34:15 UTC)

`vmctl node service-apply --plan /etc/agents-cloud-input/service-plan.json` was
run again with the same plan file (`c9f6710b…`, plan `199beab5…`):

- exit 0, `SplitServicesRunning`, `replayed: true`;
- helper PID 39614 and node PID 39634 unchanged, with `NRestarts=0` for both;
- boot enablement still `disabled`.

A before/after probe compared every unit, `/etc/agents-cloud-services`
configuration file, CA copy and installer journal file
(`intent.json` `94801bd8…`, `complete.json` `90c8cf1b…`). All hashes are
identical. The directory listings are identical, apart from the agent's own
state directory.

## Restart of both sides

**Before:** the node was `a29b9f46…`, Ready, sequence 10, host generation
`840ebfff…`. The operator's target-project inventory was `{"machines":[]}`.

**Control plane (06:34:40 UTC).** `systemctl restart agents-cloud-control-plane.service`
returned 0:

- health returned within 2 s, on new PID 39958 with `NRestarts=0`;
- the node agent logged `Terminal/Desktop/File stream relay unavailable; reconnecting without replay`, then `Heartbeat accepted`;
- by 06:35:18 the node-agent (PID 39634) held three established connections to `127.0.0.1:18443`;
- the API showed the same node, Ready at sequence 11, with policy approved and smoke current.

**Node side (06:35:27 UTC).** `systemctl restart agents-cloud-helper.service agents-cloud-node.service`
returned 0:

- new helper PID 40035 and node PID 40053, with `NRestarts=0`;
- `identity.json` still names `a29b9f4691c8a799a6e3359ac8bf3351`;
- the installer `complete.json` is unchanged and there was no re-enrollment. The ticket had already been consumed.

The helper reported a new host generation, `301f4f83…`. The node therefore
returned to **Validating** at sequence 13, and automatic qualification booted a
new challenged microVM. By 06:36:23 the node was **Ready** again with policy
approved and smoke current. By 06:36:37 there were three established relay
connections from PID 40053, and no VMM remained.

**After:** there is still exactly one node with the same ID, and the inventory
is still empty.

**Limits:**

- The inventory was empty during these restarts, because no workload existed yet. Rediscovery of a live machine is not shown.
- Relay connections were observed at the socket level only. Product terminal, desktop and file use across a restart is not shown.
- The helper restart changed the host generation and forced re-qualification (about 50 s Validating). This is recorded, not judged.

## Node revocation

Not run. Run it after step 3 completes and the machine, transfers and holds are
settled, then verify the outcome. If revocation fails, do not recreate identity.

## Host state

- Boot `d7a1d856…` unchanged; no reboot and no NeedsReboot.
- Parent comparison equal (see the install report).
- The installation is left running for step 3.

## After the step-3 run (06:50–07:00 UTC)

The [step-3 workflow run](m3-lab02-step3-run-2026-11-18.md) failed in its first
browser phase, and its machine was settled with an ordinary delete. Following the
stop-on-failure rule, neither remaining M1 item was run:

| Item | Outcome |
| --- | --- |
| Live-machine rediscovery across a restart of both sides | **Not run.** The runner deletes its own machine only after a pass; here it failed and the machine was settled. No CP or node restart was performed in this session |
| Node revocation | **Not run.** Revocation ends node `a29b9f46…` permanently, with no un-revoke. A step-3 rerun on this installation needs that identity, and identity must not be recreated |

State observed by the end of the session:

- Node `a29b9f4691c8a799a6e3359ac8bf3351`, Ready at sequence 51, policy approved, smoke current;
- CP, helper and node with unchanged PIDs and `NRestarts=0`;
- the inventory holds only the deleted machine `35719436…`. The maintenance plan shows `machines: []`, `runtime_drained: true` and `retained_disks: 0`.

Both items stay open. Run them after a passing step-3 rerun, in the
[execution order](../runbooks/milestone-execution-order.md#serialized-lab02-sequence):

1. live-machine rediscovery;
2. settling machines, transfers and holds;
3. `vmctl user node-revoke --node ID --confirm ID`, then verify that the node is refused.

## After the step-3 rerun (07:21–07:36 UTC)

The [step-3 rerun](m3-lab02-step3-rerun-2026-11-18.md) used the PR #390 adapter.
It failed in its first browser phase, because the Colima VM hosting the browser
executor ran out of memory and its global OOM killer killed the executor. Its machine `fffa5178…` was settled with an ordinary delete. Following
the stop-on-failure rule, neither remaining M1 item was run:

| Item | Outcome |
| --- | --- |
| Live-machine rediscovery across a restart of both sides | **Not run.** It requires a passing workflow first. No CP, helper or node restart was performed in this session |
| Node revocation | **Not run.** It ends node `a29b9f46…` permanently. It must follow a passing workflow and rediscovery, and identity must not be recreated |

State at the end of the session:

- node `a29b9f4691c8a799a6e3359ac8bf3351`, Ready at sequence 114, policy approved, smoke current;
- CP, helper and node with unchanged PIDs and `NRestarts=0`;
- the inventory holds only the deleted machines `35719436…` and `fffa5178…`. The maintenance plan shows `machines: []`, `runtime_drained: true` and `retained_disks: 0`.

Both items stay open.

## After the step-3 rerun 3 (09:04–09:33 UTC)

The [step-3 rerun 3](m3-lab02-step3-rerun3-2026-11-18.md) ran on a quiesced Colima
VM, after `memory_probe.py` exited 0, with the PR #396 adapter (`8dc5b595…`). It
failed in its first browser phase at the adapter's `file_browser` stage. Memory
was not the cause. The node's periodic certificate rotation dropped every relay
while the first browser download's `prepare` request was waiting, and the CP
answered `503` after its 15 s deadline. Machine `94c5e927…` was settled with an ordinary delete. Following
the stop-on-failure rule, neither remaining M1 item was run:

| Item | Outcome |
| --- | --- |
| Live-machine rediscovery across a restart of both sides | **Not run.** It requires a passing workflow first. No CP, helper or node restart was performed in this session |
| Node revocation | **Not run.** It ends node `a29b9f46…` permanently. It must follow a passing workflow and rediscovery, and identity must not be recreated |

One relevant observation for the restart item: certificate rotation drops and
reconnects every relay "without replay", as a CP restart does. It recurs about
every 45 minutes on this node (07:13:48, 07:59:05, 08:44:31, 09:30:00). The node
identity, sequence and Ready state were preserved across each rotation.

State at the end of the session:

- node `a29b9f4691c8a799a6e3359ac8bf3351`, Ready at sequence 318, policy approved, smoke current;
- CP, helper and node with unchanged PIDs and `NRestarts=0`;
- the inventory holds only the deleted machines `35719436…`, `fffa5178…` and `94c5e927…`. The maintenance plan shows `machines: []`, `runtime_drained: true` and `retained_disks: 0`.

Both items stay open.

## After the step-3 rerun 4 (10:28–11:41 UTC)

The [step-3 rerun 4](m3-lab02-step3-rerun4-2026-11-18.md) ran on release
`f0544afa`. That release does not include the merged relay rotation fix (PR #407),
so the run was started under an operator timing gate: 1 min 52 s after the node
certificate rotation at 11:00:31, with the next rotation expected at about
11:45:31. No rotation occurred during the run, and memory was not a factor. The
run failed in its first browser phase, at the adapter's `desktop_control` stage
(`browser_timeout`), after the create, the detached package install, the CLI
files and the adapter's terminal and browser-file stages. Machine `9f38618a…` was
settled with an ordinary delete. Following the stop-on-failure rule, neither
remaining M1 item was run:

| Item | Outcome |
| --- | --- |
| Live-machine rediscovery across a restart of both sides | **Not run.** It requires a passing workflow first. No CP, helper or node restart was performed in this session. The restart payloads are committed under `scripts/lab/m3_lab02_qga/` for a later run, but were not sent. Review of PR #415 revised both before merge (`m1-restart-cp.sh` `72344094…`, `m1-restart-node.sh` `d46d41bc…`, replacing the unsent `127d7a41…` and `3b5ef655…`): the node payload no longer restarts the helper while a VMM runs, because the helper's default `KillMode=control-group` would kill the live machine's VMM in its delegated cgroup |
| Node revocation | **Not run.** It ends node `a29b9f46…` permanently. It must follow a passing workflow and rediscovery, and identity must not be recreated |

Rotation is recorded for the restart item. The node-agent journal shows the
relays dropping and reconnecting "without replay" at 09:30:00, 10:15:18 and
11:00:33, about every 45 minutes. Node identity, Ready state and sequence
continuity were preserved each time.

State at the end of the session (11:40 UTC):

- node `a29b9f4691c8a799a6e3359ac8bf3351`, Ready at sequence 485, policy
  approved, smoke current, certificate expiry 12:00:31;
- CP, helper and node with unchanged PIDs (39958, 40035, 40053) and `NRestarts=0`;
  boot `d7a1d856…`, with no `reboot-required`;
- the inventory holds only the deleted machines `35719436…`, `fffa5178…`,
  `94c5e927…` and `9f38618a…`. The maintenance plan shows `machines: []`,
  `runtime_drained: true` and `retained_disks: 0`.

Both items stay open.
