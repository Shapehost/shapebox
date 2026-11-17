# Recovery delivery with the ordinary daemon stopped

Use `scripts/lab/ordinary_recovery_delivery.py` for the failed lab's closed-node
state. The older `checkpoint_transition_delivery.py` wrapper requires a running
ordinary daemon and restores it after execution; it is not the delivery procedure
for this retained failure. This wrapper never starts the ordinary daemon, stops
an uncertain CLI, or controls the root helper.

The separately prepared helper must already run the reviewed binary in
`helper-recovery` mode using a protected, explicitly pinned helper configuration.
Its effective identity must be root with the configured service GID; the retained
lab requires GID 61002. The original node service must be inactive or failed with
MainPID 0, no pending job, no activation source and no populated service cgroup.
The original installed node unit, state bindings and systemd credentials remain
in place. No enrollment or ordinary reconciliation is started to obtain them.

The recovery binary can differ from the source binary named in the original node
unit. Only a temporary node-service ExecStart override uses the recovery binary.
The wrapper preserves LoadCredential and BindPaths, bounds the oneshot to 750s,
records its actual exit and output digests, removes only its own override, reloads
systemd and verifies the original service definition is restored but stopped.
It does not rewrite preflight, qualification captures, installer journals,
original node/helper configuration, checkpoint state or accounting records.

## Protected input

Supply a root-owned 0600 JSON file under a root-owned directory with no writable
ancestors. Required keys are:

- `version`: 1 and `scope`: `isolated_stopped_ordinary_recovery_delivery`.
- `boot_id`: the independently verified current guest boot UUID.
- `source_binary_sha256`: the original binary hash in the installed node unit's
  `/opt/agents-cloud-services/releases/<sha256>/node-agent` command.
- `node_unit_sha256`: the hash of the untouched installed node unit.
- `recovery_binary`: exact `{ "path": "/protected/reviewed/node-agent", "sha256": "..." }`.
- `helper_config`: exact path/hash pin for the configuration passed directly to
  the running helper's `helper-recovery --config` command.
- `helper_gid`: the explicit effective helper service GID, 61002 for this lab.
- `command` and `arguments`: either `ordinary-resume-recovery-deliver` with exactly
  `operation` and `command_sha256`, or `ordinary-resume-recovery-repair-deliver`
  with exactly `repair` and `command_sha256`. Operation/repair IDs are 32 lowercase
  hex characters; hashes are 64. Repair selection requires the separately reviewed
  repair implementation and its actual CP-issued authorization.

The wrapper requires the root helper's process/executable/unit identity to remain
stable through delivery. A changed helper causes refusal, not termination. It
shares the existing host delivery lock with the original wrapper. Concurrent
external root/systemd administration is outside this lock's contract.

```sh
python3 /reviewed/source/ordinary_recovery_delivery.py \
  --config /protected/actual-delivery.json \
  --work-dir /protected/new-delivery-receipts \
  --execute-stopped-recovery-delivery
```

The work directory must be new. Keep all output and receipts, including failures.
This action is one exact CLI delivery; it does not authorize a fresh recovery
operation, a normal resume, deletion or resource release.

## Interruption

Use the original work directory:

```sh
python3 /reviewed/source/ordinary_recovery_delivery.py \
  --work-dir /protected/new-delivery-receipts --recover \
  --execute-stopped-recovery-delivery
```

Recovery never redelivers the CLI. It requires the node to be stopped and verifies
owned override bytes, original unit bytes and the same boot. After a start intent,
an actual later CLI exit is required; an old daemon exit is not accepted. A live
or uncertain execution retains the override and evidence. Removal interrupted
before daemon reload can finish safely without starting the normal daemon.
Restoration does not imply the recovery operation succeeded: inspect the separate
CLI exit and typed helper/CP receipt. The distinct product repair operation handles
an interrupted recovery execution; this wrapper repairs only its service override.

## Validation boundary

Ten focused adapter tests pass for success/failure while leaving the daemon
stopped, lost reply without redelivery, uncertain/old exit refusal, wrong helper
mode/GID, queued activation or surviving descendants, changed boot/foreign
override, interrupted override removal and exact selector restrictions. They use
fake systemd/process observations and real temporary receipt files. Actual
systemd credential delivery and installed recovery remain unverified; stage and
review the complete helper setup, product repair and disposal/cleanup paths before
using this against retained lab state.
