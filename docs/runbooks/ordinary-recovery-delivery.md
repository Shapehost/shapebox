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
retains a successful oneshot with `RemainAfterExit=yes`, records its actual exit
and output digests, stops only that verified already-exited oneshot, removes only
its own override, reloads
systemd and verifies the original service definition is restored but stopped.
It does not rewrite preflight, qualification captures, installer journals,
original node/helper configuration, checkpoint state or accounting records.

## Preparing the closed helper service

This is a separate operator procedure before using the delivery wrapper. It has
not yet been executed on the retained lab. Do not use the ordinary installer or
same-boot binary handoff to manufacture a current qualification: the recovery
helper opens the original retained fleet and keeps its historical generation.

1. Freeze the composed recovery/repair/disposal/cleanup source and record its
   static Linux binary digest. Review the full cleanup path before installing it.
   Recheck the exact guest UUID and boot, stopped helper and node, empty service
   cgroups, no activation jobs/drop-ins and absence of the original helper/VMM
   processes. A changed boot or live/uncertain process requires a new assessment.
2. Preserve and hash both original unit files, all original service configuration,
   preflight/qualification captures and installer journal. Stage the new binary
   and a separate helper configuration under new root-owned protected paths;
   keep the original files unchanged. Copy the original helper configuration,
   adding only `historical_recovery` and `ordinary_resume_recovery_policy`.
   Preserve its socket, peer UID, socket GID, resource policy, qualification
   reserve, fleet limits, trust, profile and preflight references exactly.
3. Bind `historical_recovery` to the original accepted node generation and base
   profile digest, plus freshly verified workspace/fleet device and inode.
   A hash of the profile JSON file is an input-integrity pin, not the runtime's
   canonical profile digest. Bind the ordinary recovery policy to the audited
   historical helper path/digest, exact protected source-provenance digest and
   the new recovery binary digest. These values come from retained signed
   evidence; never generate a substitute qualification or change payload owners.
4. Prepare an exact helper-unit diff: change its single `ExecStart` to the pinned
   new binary with `helper-recovery --config <separate-protected-config>`, and
   change `Restart=on-failure` to `Restart=no` for this explicit recovery session.
   Preserve `Type=notify`, `NotifyAccess`, root UID, GID 61002, delegated subtree,
   runtime directory, dependencies and other unit settings. The delivery wrapper
   requires a helper with no drop-ins. Retain the original unit bytes for later
   restoration; do not rewrite the installer journal to claim this is an upgrade.
5. Verify the existing network prerequisite is already `active/exited`, with its
   original unit/executable, successful recorded exit and no pending job. Starting
   the helper must not be used to rerun `network-prepare` as an incidental
   dependency. Recheck the stopped node and exact pinned inputs immediately
   before replacing the helper unit and reloading systemd. Start only the helper.
6. Record its readiness result, PID/start ticks, executable digest, boot, effective
   UID 0/GID 61002 and exact unit/config digests. Verify the node remains stopped,
   the existing network prerequisite was not reexecuted, and original inputs and
   retained payloads are unchanged. Then construct the wrapper input below from
   these actual observations. Readiness is not terminal-recovery acceptance.

A failed or interrupted helper start does not authorize an automatic retry or
stopping an uncertain process. Retain logs, unit bytes, staged inputs and service
state. Resolve its actual process identity first. Restore the original unit only
after proving the recovery helper and descendants absent; reload and leave both
ordinary services stopped. Never restart the old helper as a rollback shortcut.
Final restoration/removal belongs to the separately verified typed teardown.

### Retained lab observation, 17 November 2026

Read-only QGA observations at 12:02 UTC verified guest
`cb9d447f-5fc1-4e42-9358-4db0d7925d83` on boot
`d7a1d856-0f6c-4926-9782-064907e41b68`. Both helper and node were inactive/dead,
MainPID 0, with no pending jobs, activation sources or drop-ins. The network
prerequisite was active/exited with successful original PID 4439 from 08:15:51;
this is not permission to rerun it. No service was started or changed.

| Retained input | Observed identity |
| --- | --- |
| Helper unit SHA256 | `27e54106279654e3558a2dbe5f75c8dee68ceb801d1b09b8b28487d606d3a2cb` |
| Node unit SHA256 | `9db2e0807783be96573db85807dfe8cd4dfcde21f695b2eb3883e566517b7218` |
| Network unit SHA256 | `a242f3f3343e59e71e8a9be9fbf1a81b1995b54dd3215b09991d610d17c4b7ea` |
| Original helper configuration SHA256 | `4dab12aac84c452c14eba5a3d59770b5ea18887f695a6cf13c93c9f27fbb6636` |
| Profile JSON file SHA256 | `7d72b9659735540d601a39d0dfc777df9dc93c3e7d1c3d5a82ad15c15ce1cd9b` |
| Runtime workspace device/inode | `64784 / 1287696`, root:root, 0700 |
| Fleet directory device/inode | `64784 / 67479311`, root:GID61002, 0700 |

The retained configuration selects peer UID/socket GID 61002, runtime UID/GID
base 200000, 2 vCPUs, 3072 MiB RAM and 45056 MiB disk. These are the existing
fleet envelope, not a new allocation. Raw operator-local observations are in
`agents-cloud-network-run-d03ddde7/recovery-service-inputs-1` (QGA 19176) and
`recovery-network-dependency-1` (QGA 19190). Revalidate all time-sensitive state
before execution. Source cleanup, composed-binary qualification and actual
helper startup remain unverified.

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
- `command` and `arguments`: `ordinary-resume-recovery-deliver`,
  `ordinary-resume-disposal-deliver`, or `ordinary-resume-disposal-progress` with
  exactly `operation` and `command_sha256`. The progress command is read-only;
  it does not authorize mutation.
- `ordinary-resume-recovery-repair-deliver` requires exactly `repair` and
  `command_sha256`. `ordinary-resume-disposal-repair-deliver` requires exactly
  `operation`, `command_sha256`, and `repair_operation`; the last becomes the
  CLI's `--repair-operation` flag. Operation/repair IDs are 32 lowercase hex
  characters; hashes are 64. Disposal/repair selection requires the separately
  reviewed product implementation and its actual CP-issued authorization.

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

The import closure is this file plus `checkpoint_transition_delivery.py` and
`checkpoint_transition_handoff.py` (both standard library only since M5 G7). It
still imports them by name, so stage the three files together and do not run it
under `python3 -I`.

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

**Systemd 257 (M5 G7).** `scripts/lab/run_m5_delivery_systemd.sh` reruns
`test_ordinary_recovery_delivery_systemd.py` on systemd 257 (debian:trixie):
9 tests pass. It needs a `/run` tmpfs mounted with `exec`, and before the
shared `identity()` waited for the exec it raced the helper's start.

Eleven focused adapter tests pass for success/failure while leaving the daemon
stopped, lost reply without redelivery, uncertain/old exit refusal, wrong helper
mode/GID, queued activation or surviving descendants, changed boot/foreign
override, interrupted override removal exact selector restrictions and changed effective credential/state bindings. They use
fake systemd/process observations and real temporary receipt files. Real systemd 255.4-1ubuntu8.15 validation also passed in a disposable local ARM64
container: three test methods in 3.000s, including four subprocess interruption
points (override install, recorded CLI exit, terminal-stop intent, override removal).
The synthetic CLI ran as UID/GID 61002 and read its actual systemd credential and
bound state file. Both successful and failed CLI execution left normal admission
closed; the original helper identity and node unit bytes remained unchanged.

The container had no network, no host mounts and no KVM, with private cgroups,
1 CPU, 512 MiB RAM and 128 PIDs. Privileged mode was scoped to this disposable systemd
fixture. Its fresh `/run` tmpfs was made shared only inside the container to support
systemd's credential mount propagation; no host propagation was enabled. The
initial private-mount failure was retained. The reason is consistent with the
[upstream systemd credential-mount explanation](https://github.com/systemd/systemd/issues/39501).

The successful CLI initially exposed a real wrapper bug: an inactive successful
oneshot could be garbage-collected before its exit properties were read. Keeping
it active/exited until its exact receipt is recorded fixes that race; the wrapper
never stops a live or uncertain CLI. It then stops only the proven completed
oneshot before removing the override. Another observation was `LoadCredential`
rendered as `[unprintable]` by systemctl; the wrapper now compares typed D-Bus
credential and BindPaths values, including after restoration.

Raw final log SHA256: `f805591110466d7301c36bbf4da858ff9cfae74ba873ac688ff174db7f41d6cb`.
All five owned fixture containers were removed and absence verified. These tests
prove the service-delivery mechanics with synthetic executables, not actual helper
recovery, KVM, product receipts or installed lab acceptance. Complete helper setup,
product repair and disposal/cleanup review remain required before lab use.

## Disposal selector validation

The wrapper accepts the three exact disposal delivery/progress/repair commands
without reopening the ordinary daemon. Thirteen adapter tests pass (0.042s),
including missing/extra/invalid repair selectors and same-unit disposal delivery.
An additional real-systemd method exercises all three selectors as UID/GID61002,
reading the actual credential and state binding and leaving the original node
stopped with unchanged helper identity (1.533s). It uses the same isolated
container limits and synthetic binary contract described above; its owned
container was removed and absence verified. This validates wrapper arguments and
service mechanics, not the still-separate product disposal/repair implementation.


## Ordinary source-cleanup selectors

The stopped-node wrapper also accepts these exact product CLI selectors:

| Command | Required argument keys |
| --- | --- |
| `ordinary-resume-cleanup-deliver` | `operation`, `command_sha256` |
| `ordinary-resume-cleanup-progress` | `operation`, `command_sha256` |
| `ordinary-resume-cleanup-repair-deliver` | `operation`, `command_sha256`, `repair_operation` |

All IDs must be actual admitted operation IDs and all hashes must match their
typed immutable commands. The wrapper emits `--repair-operation` only for the
explicit repair selector. It rejects missing selectors, extra admission/phase
fields and unrecognized commands. The original installed credentials, helper
identity, unit restoration and stopped-node checks are unchanged.

Fifteen adapter tests passed. One new actual-systemd fixture method exercised all
three cleanup selectors as UID/GID61002 with original credential/state bindings,
verified the exact operation and repair-operation arguments and left the normal
node stopped/helper unchanged. It passed in 1.589s on pinned local ARM64 image
`sha256:9bd26ad900bb5e0f4dee75839e957a89ae89c2b7ab1e76050e559790e946b948`.
The disposable privileged fixture had no network, host mounts or KVM, private
cgroups, 1 CPU, 512 MiB and 128 PIDs; /run propagation was confined inside it.
The owned container was removed. The synthetic stub does not execute product
cleanup or release accounting.

Private evidence:
`stopped-delivery-systemd/cleanup-selectors-20261117/systemd.log` SHA-256
`ea561084467c43a7d9655bb3fbd73e385b45dcec386a7dc02b3ddfbf5a058067`;
`validation.json` records the image, exact container, exit 0 and removal.
Product backend/CP/node composition and installed cleanup remain separate gates.


## Expired node certificate through the stopped unit

A fresh read-only d03 lab observation on 17 November 2026 found the original node certificate expired at 10:01:09 UTC. The node ID remains `3b9ec0b588b958292a344dc3a44491f6`, and installed server/node CA files match their retained originals. This is a prerequisite observation, not renewed authentication.

The wrapper admits the supported `certificate-recovery-prepare` command with empty `arguments`, and `certificate-recovery-redeem` with exactly `{"ticket_id":"<32 lowercase hex characters>"}`. Redemption maps the ID to `/var/lib/agents-cloud-node/recovery-ticket-<id>.json` inside the existing state binding. It accepts neither a token nor an arbitrary ticket path. The node CLI still checks the protected file and exact pending CSR/issuer/node identity. Place the authorized ticket in original state with configured-node ownership and mode0600; do not pass it as a systemd credential whose ownership differs from the node UID.

Use the existing [certificate recovery procedure](../node-certificate-recovery.md) to issue the administrator-authorized ticket between preparation and redemption. This wrapper retains its running historical-helper requirement and preserves the original installed credentials/state, closed ordinary node, one-shot invocation and explicit uncertain-delivery recovery. It does not issue tickets, enroll nodes or restart ordinary processing. After verified redemption, retain sanitized identity/accounting proof and remove only the owned ticket through the operator procedure.

Local validation: 17 adapter tests pass. An actual isolated systemd container exercised both synthetic certificate selectors as UID/GID61002, read the installed configuration/state and node-owned protected ticket, and left the original node stopped and helper unchanged (1.515s). The container had no network, host mounts or KVM; its private cgroups/run filesystem were bounded to1CPU/512MiB/128tasks. It was removed and absence verified. This proves delivery bindings only, not installed certificate recovery. Evidence: `/Users/cristian/.local/share/agents-cloud-tools/stopped-delivery-systemd/certificate-selectors-20261117/`.

### Recovery executable behind a private ancestor

A root-readable recovery binary under a root0700 ancestor cannot be executed
directly by the installed node UID, even when the file is0555. The stopped-node
wrapper binds the exact pinned source file read-only into its temporary service
namespace at `/run/lock/agents-cloud-recovery-node-agent` and executes that path.
A private read-only tmpfs covers the existing `/run/lock` directory only inside
the command's namespace. The original source path and helper remain unchanged;
no chmod, binary copy, host target file or ordinary daemon restart is performed.
The node's state lock remains inside its original bound state directory, and the
wrapper's lock is `/run/agents-cloud-transition-delivery.lock`.

The wrapper requires the original effective `BindReadOnlyPaths` and
`TemporaryFileSystem` lists to be empty, a canonical root-owned `/run/lock`, and
no existing target entry, including a dangling symlink. It records the parent
inode/mode and original typed namespace properties, verifies the exact temporary
binding before command start, and verifies restoration after removing its owned
override. Original credentials and writable state bindings remain independently
checked. An uncertain invocation is never retried by restoration.

Nineteen adapter tests pass. Actual isolated systemd testing reproduced exit203
with the private0700 source parent, then executed the same source inode as
UID/GID61002 using the namespace binding. Eight methods passed in9.636s, including
certificate/cleanup/disposal/peer selectors, failed exit retention and four real
wrapper process-exit/restoration boundaries. An additional actual-systemd refusal
method passed in0.332s for a preexisting target file, dangling symlink and namespace
override. The source inode/parent permissions, helper identity, host `/run/lock`
inode and entries were unchanged; no host target remained and the ordinary node
stayed stopped. The first trial's newly-created mountpoint residue was retained
as failed test evidence and corrected by using the existing `/run/lock` mountpoint.

Evidence: `/Users/cristian/.local/share/agents-cloud-tools/stopped-delivery-systemd/private-executable-20261117/`.
The owned disposable container was removed and absence verified; it had no
network, host mounts or KVM. This proves the synthetic delivery adapter, not an
installed certificate renewal. Only `ordinary_recovery_delivery.py` changes at
runtime; its imports `checkpoint_transition_delivery.py`,
`checkpoint_transition_handoff.py` and `persistent_user_workflow.py` remain
identical to the reviewed a0432516 delivery bundle. PR314 publication work is not
a dependency.

Since the lab-tooling maintenance after #472, both delivery tools' oneshot
drop-ins also set empty `SuccessExitStatus=` and `RestartPreventExitStatus=`, so
a node unit from a release with #472 (which lists exit 77 in both) cannot turn a
delivery command's exit 77 into `Result=success`. Each tool still requires
`ExecMainStatus=0` with `Result=success` for success; nothing else changed.

- `checkpoint_transition_delivery.py`: this is its only change since a0432516
  (`d3bbe812c90b7bec…`).
- `ordinary_recovery_delivery.py`: this is its only change since the
  private-executable revision above (`0e02b3a8`, `2d7a5aaf0d78f7cb…`, staged
  for the retained-d03 delivery); that revision already differed from a0432516.
- `persistent_user_workflow.py` also changed after a0432516 (`12a9b6ed`,
  `51ed4e87`: the detached package install; its current bytes are pinned in the
  M3 runbooks), so the "remain identical" sentence above describes the
  17 November bundle only.

The evidence above is for those earlier bytes. A later delivery run stages the
files at the merge commit of this change and records their hashes, which no
runbook pin table lists.
