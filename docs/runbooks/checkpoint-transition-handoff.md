# Isolated same-boot node/helper handoff

`scripts/lab/checkpoint_transition_handoff.py` is an opt-in Linux-root lab tool,
not an installer upgrade or a checkpoint recovery mechanism. Use only after a
separate reviewed cleanup/admission decision. A successful receipt proves the
bounded service handoff; it explicitly records `runtime_acceptance: false` and
requires fresh target qualification. It does not authorize deleting retained
checkpoints, changing resource policy, rewriting the installer journal or
retrying an older failed resume.

**The [M5 hold](m5-lab02-installed-transition.md) suspends both handoff
and recovery for sealed tool `407fc408beb5`.** Its frozen inventory
can miss active KVM descriptors. The commands below document the
protocol. Do not run them with this pin.

## Inputs and execution

Stage the reviewed script with its existing `persistent_user_workflow.py` import
closure. Supply a root-owned 0600 JSON file under a protected directory. Every ancestor of
inputs, work/backup directories and installed destinations must be a root-owned
directory without group/world write permission; sticky `/tmp` is not accepted. Its exact
keys are `version` (1), `scope` (`isolated_m5_same_boot_binary_handoff`), `boot_id`,
`installed_binary`, `target_binary`, `units`, `target_units`, `target_preflight`,
`configs`, `installer_journal`, and `deadline_seconds` (30–180). Every file pin is
exactly `{"path": "/absolute/path", "sha256": "<actual SHA-256>"}`. Generate pins
from current protected bytes; the test fixture is not an operational config.

`units` and `target_units` map exactly `agents-cloud-node.service` and
`agents-cloud-helper.service` to their pins. Installed units must reside directly
in `/etc/systemd/system`, with no drop-ins, queued jobs, activation dependencies,
stop commands, success/failure actions or forced restart statuses. Both initially
use `Restart=on-failure`. The source executable is the pinned content-addressed
`/opt/agents-cloud-services/releases/<sha256>/node-agent`; the distinct target is
staged into a new content-addressed release. Target unit bytes may change only
that executable path, once. Target preflight JSON may change only the node-agent
artifact path/hash, and only to the target's own self pin
(`/opt/agents-cloud-services/releases/<target sha256>/node-agent`, `<target sha256>`):
the version 2 preflight digest is then unchanged; any other pin changes it and the
transition diff refuses ([preflight digest](../m5-transition-preflight-digest.md#6-the-implemented-contract-b)). Pin all installed runtime configuration files (5–8), including
helper, node, preflight, smoke-profile and runtime-trust. The helper must retain
its resource policy/capacity and the exact delegated workload cgroup root.

Run on the independently verified isolated guest, using a new protected work path:

```sh
python3 /reviewed/source/checkpoint_transition_handoff.py \
  --config /protected/actual-handoff.json \
  --work-dir /protected/new-handoff-receipts \
  --execute-isolated-lab-handoff
```

The wrapper closes node admission, journals an atomic temporary helper-unit
change to `Restart=no`, reloads systemd, and checks that the helper's PID, start
time, invocation and executable did not change. It freezes the exact helper
cgroup, verifies its inode and frozen descendants, and requires the helper main
PID in that inventory. Threaded cgroups are refused. Every task's cgroup
membership and descriptor table is examined: character devices are compared to
`/dev/kvm` by device identity, and KVM VM/vCPU anonymous descriptors are refused.
Unreadable, disappearing, oversized or incomplete inventories fail closed.

Only after this barrier does it use `cgroup.kill` while frozen, observe empty,
and stop the helper unit. This order avoids systemd stop thawing the workload
before the absence check. It replaces the two unit files and preflight atomically,
hashes the exact staged target bytes before any service start, starts the target
helper, records admission reopening intent, then starts the
node. Original release bytes, other pinned configurations and installer journal
remain checked. Original/target units retain their exact restart policy bytes.
Only the owned service pair is operated; unrelated application health is not
established by this tool. A host lock serializes this wrapper, not arbitrary root
operators; concurrent external unit/cgroup changes are outside its contract.

## Interrupted runs

Keep the entire protected work directory, backups, pending files and staged
release. Do not rerun a fresh handoff against the same target release. For
`407fc408beb5`, preserve the current state and escalate without running
`--recover`. Recovery of a running target uses the same inventory check
as the forward path. The historical same-boot command was

```sh
python3 /reviewed/source/checkpoint_transition_handoff.py \
  --work-dir /protected/new-handoff-receipts --recover \
  --execute-isolated-lab-handoff
```

Recovery validates current bytes against the journaled source/target/temporary
forms. A still-running original helper is preserved and its owned freeze thawed
after original files are restored. A live target, before admission reopened,
must pass the same restart-suppression and frozen no-KVM barrier before removal.
Unknown states, changed identities, active KVM and uncertain inventories remain
retained for review. Once admission *may* have reopened, automated recovery is
refused even if the node start did not complete. The same conservative boundary
applies if recovery itself crashes while reopening source admission. Partially
staged releases are retained, not automatically deleted.

## Local validation, 17 November 2026

Focused Python tests: `PYTHONPATH=scripts/lab python3 -m unittest -v
 test_checkpoint_transition_handoff` — 4 passed, covering exact policy editing,
walk errors, missing mainPID and unsupported threaded domains.

Actual systemd 255.4-1ubuntu8.15 ran in a dedicated local Linux/arm64 container
from existing image `9bd26ad900bb`: private cgroup namespace, no network, no host
mounts/socket, 1 CPU, 512 MiB and 128 PIDs. It required privileged mode solely in
that disposable fixture. The opt-in test module refuses a non-container PID1,
pre-existing project units and an existing `/dev/kvm`.

`python3 -m unittest -v test_checkpoint_transition_handoff_systemd` — final revision: 6 test
methods passed in 8.274s. They verify target handoff and suppressed restart after
kill; recovery from restart suppression, freeze, partial target replacement and
live target; refusal after admission reopening intent; and refusal of an
alternate-path device held only in a nonleader thread after `CLONE_FILES`
unshare. The synthetic character device used `/dev/full` identity, never real
KVM. Source release/journal hashes and restored source PID/policies are asserted.
The final suite includes both destructive-boundary crashes (also passed in an
earlier focused run in 1.815s):
`kill_intent` before the write preserves the original source PID; interruption
after `cgroup.kill` and before `helper_empty` observes MainPID 0 and starts a new
source PID during recovery. A protected leaf beneath a writable or non-root-owned
ancestor is refused, while the same bytes under a restored safe chain pass.
The stub source is retained as `checkpoint_transition_handoff_stub_test.go.txt`;
build two static fixtures with `-X main.revision=source` and `target`, staged as
`/opt/handoff-test/source` and `target` with root ownership alongside the script.
The script imports only the standard library, so the script is its whole closure,
and it runs under `python3 -I`. Set `AGENTS_HANDOFF_TEST_CONTAINER=isolated-local-systemd`
only inside this disposable test environment. These tests do not qualify a real
node-agent runtime, perform a production upgrade or prove workload recovery.

**Systemd 257 and the installer's units (M5 G7).** `scripts/lab/run_m5_delivery_systemd.sh`
reruns these six tests on systemd 257 (all pass). Its own test drives the
lab02 payloads `handoff-stage.sh`/`handoff-run.sh` on the units the service
installer emits: a node unit with `User=61002` and the #472 exit lists, and a
`Type=notify` helper that `Requires=agents-cloud-network.service`. It found
that the tool created the target node-agent with the caller's umask. Under the
payload's `umask 077` that file was `0500`, which UID 61002 cannot execute, so
the target node failed with 203/EXEC after admission reopened. The fixtures
above run the node as root, which hid this. `write_new` now sets the mode
explicitly. The tool also waits a bounded time for the target node's exec,
because a `Type=simple` start returns before `/proc/<pid>/exe` names the
release. A read-only `--validate-config` runs every check of a new run.

The exact owned test container `agents-cloud-handoff-systemd-local` was stopped
and removed after validation; filtered container inventory then returned no
matching container. No remote guest or existing application was changed.
