# Controller evidence for the first networked checkpoint run

The raw lab harness summary is not closed-gate acceptance. Only the controller's
`acceptance.json` with `completed: true` establishes the combined local gate and
external witness checks. A missing file, `failure.json`, failed command, missing
released marker, unmatched CP operation, inadequate samples or unstable clock
bounds leaves the gate incomplete.

Run this controller on the operator machine, where existing SSH configuration and
identities remain. Do not copy SSH keys or witness credentials into the lab for
sampling. The current lab is reached through the parent at
`root@192.168.50.141`, with QGA targeting the existing libvirt VM
`agents-cloud-m0-01`, pinned to UUID
`7d884427-4524-4109-a73b-fc847229a72d`. Confirm the exact VM name against the owning inventory
before invoking a run. The witness alias is `agents-cloud-network-test`.

The controller opens its own warmed SSH multiplex connections under separate
private `/tmp/ac-clock-*/socket` paths. It uses strict host-key verification and
batch authentication, does not adopt existing multiplex sockets, and closes its
masters on exit. The VM name is rechecked with `virsh domuuid` before each read and QGA commands
use that pinned UUID. The lab clock is read with QGA `guest-get-time`; reports are read
through bounded QGA guest-exec calls with no shell, fixed report paths, no-follow
file opens and stable inode/content checks. No direct lab SSH endpoint is assumed.

Example, after building and pinning the selected source and preparing the private
network configuration and a reviewed controller-local launcher:

```sh
python3 scripts/lab/checkpoint_network_witness_controller.py \
  --witness-ssh-alias agents-cloud-network-test \
  --parent-ssh-target root@192.168.50.141 \
  --lab-vm agents-cloud-m0-01 \
  --lab-vm-uuid 7d884427-4524-4109-a73b-fc847229a72d \
  --run-id RUN_ID_FROM_PRIVATE_NETWORK_CONFIG \
  --output-directory /absolute/new/controller-evidence-directory \
  --cycles 2 \
  -- /absolute/path/to/reviewed-two-cycle-lab-launcher
```

The explicit launcher runs the selected source in the isolated lab using the
normal service-split fixture with `--managed-checkpoint --checkpoint-io-reliability
--checkpoint-io-cycles 2 --checkpoint-network --checkpoint-network-config ...`,
plus its existing candidate/initrd/install flags. Its private network config must
include `closed_gate` and all five production binary pins. Keep any access-bearing
values out of command arguments; reference existing protected files. The launcher
must wait for the lab fixture's exit, propagate its exit code, and leave the
fixture's final JSON summary as its last nonempty stdout line. An asynchronous
QGA launch acknowledgment is not a completed run. The controller does not build,
deploy, reset the witness, or authorize a different VM.

For a lab with explicitly configured direct SSH, `--lab-ssh-alias ALIAS` can be
used instead of the parent/QGA options. Both paths use warmed private masters.

The sampler must produce its first run-bound record before the launcher starts.
The controller records clock bounds for both witness and lab before and after
the run. The lab archives the actual `released.json` marker before deleting its
disposable work directory, at:

```
/var/lib/agents-cloud/reports/service-split-ID/checkpoint-gate-released.json
/var/lib/agents-cloud/reports/service-split-ID/result.json
```

The report pins the marker's SHA-256 and byte length. The controller binds its
operation and command SHA-256 to the first CP-accepted `resume_runtime` and the
network restore request. It requires successful managed/network cycles and typed
cleanup, continuous external witness samples covering the held interval, no
sequence advancement during that interval, and sequence advancement after release.
It saves the exact validated sample prefix and raw report/marker alongside the
proof; the proof includes their SHA-256 values and the measured clock bounds.

Inspect `failure.json`, `run-stdout.log`, `run-stderr.log`, `witness-stderr.log`,
clock records and partial samples when a run fails. They contain no copied SSH or
witness keys. The controller terminates its read-only sampler on failure. It does
not kill a timed-out or interrupted launcher, because doing so could bypass lab
cleanup: `run-process.json` and `failure.json` retain its local PID and whether it
was still running. Reconcile that exact launcher and the lab's owned runtime before
starting another attempt. Do not infer released capacity from controller exit.
Preserve failed artifacts and use a fresh output directory for every attempt.

After a successful first two-cycle gate, the separately tracked 100-cycle run is
still required for sustained disk/network reliability. Neither a two-cycle proof
nor previously completed disk-only cycles count as that network reliability run.

### Explicit two-cycle QGA launcher

The reusable controller command is `scripts/lab/checkpoint_network_two_cycle_launcher.py`.
It takes no shared active-run pointer. Prepare a new delivered source bundle, its
independently verified `source-sha256.json` digest, a newly qualified network image,
and a private network config with `closed_gate`; then replace the controller's
command after `--` with:

```sh
python3 scripts/lab/checkpoint_network_two_cycle_launcher.py \
  --parent-ssh-target root@192.168.50.141 \
  --lab-vm agents-cloud-m0-01 \
  --lab-vm-uuid 7d884427-4524-4109-a73b-fc847229a72d \
  --bundle /opt/agents-cloud-lab/NEW_NETWORK_SOURCE_BUNDLE \
  --source-manifest-sha256 VERIFIED_MANIFEST_SHA256 \
  --source-commit VERIFIED_SOURCE_COMMIT \
  --candidate /var/lib/agents-cloud/linux-images/NEW_NETWORK_CANDIDATE \
  --network-config /opt/agents-cloud-lab/PRIVATE_NETWORK_CONFIG.json \
  --snapshot-initrd /opt/agents-cloud-lab/snapshot-bin/guest-initramfs-v2.cpio \
  --state-directory /absolute/new/local-launch-state --cycles 2
```

These paths are placeholders requiring root's delivery and review. This command
starts real work when invoked; do not run it during the existing disk gate.
Use the cycle-dependent default timeouts below; any explicit override must preserve
the controller evidence-fetch margin above the launcher observation timeout.
The launcher verifies source inventory before and after execution, checks the five
binary pins through the private config loader, requires closed-gate configuration,
and requests two cycles for the first gate. A separate run must explicitly select
`--cycles 100` on both controller and launcher. Guest stdout/stderr is captured
locally inside the guest and not relayed; only the successful terminal JSON summary
is emitted after post-run verification. Owned fixture reports retain diagnostics.

`launch-intent.json` is durable before the single launch attempt. `live-handle.json`
records the QGA PID and exact VM UUID immediately after acknowledgement.
`terminal.json` exists only after QGA reports actual process exit. Any observation
failure writes `observation-failure.json`, exits nonzero, and never restarts or kills
the guest command. A lost launch acknowledgement is explicitly uncertain even if
there is no PID file: reconcile the exact VM and lab state before any new attempt.
An observation timeout retains the handle for manual `guest-exec-status` polling.
Never treat the initial QGA PID receipt as managed-run completion.

### Separate 100-cycle acceptance

The follow-up source supports `--cycles 2` (default) or `--cycles 100` on both the
controller and its launcher. Pass the same explicit value to both. The launcher
checks the full terminal report's managed and network cycle arrays before emitting
its summary; the controller independently requires those exact counts and the
matching launcher summary. Its proof records `requested_cycles` and `observed_cycles`.
Two cycles, 99 cycles, or mismatched managed/network counts cannot satisfy 100.

The script retains its historical `checkpoint_network_two_cycle_launcher.py` name
for compatibility. Neither this option nor a longer timeout resets the RAM client
between cycles. A 100-cycle run needs a new run/config and newly pinned source bundle
including this follow-up; do not substitute it into the already staged two-cycle
bundle. Set reviewed launcher/controller timeouts for the longer run, preserving
clock/evidence-fetch margin and existing maximum bounds. No timeout alone changes
the number of cycles. The selected two-cycle bundle remains independently pinned.

Timeouts now derive from the same bounded cycle budget. For100 cycles, the guest
fixture budget is37,800 seconds, launcher observation39,600 seconds and controller
observation40,200 seconds. For2 cycles they are2,520/4,320/4,920 seconds. The
launcher adds1,800 seconds for setup/cleanup; the controller adds600 seconds for
terminal observation and evidence handling. Its witness sampler remains bounded
to another120 seconds. Explicit shorter observation overrides can still time out;
that is failed acceptance with an exact retained live handle, never permission to
restart an ongoing workload or claim the remaining cycles passed.

At ten samples per second, the maximum40,320-second sampler produces at most
403,201 rows. Its128 MiB byte bound covers approximately99 MB of maximal current
rows; parsing is controller-local and bounded. The client keeps its250 ms workload
interval, with the reviewed200,000-exchange and128 MiB-per-ledger limits. Both
client and endpoint binaries, all Python readers, source pins and a fresh endpoint
run/state must match these limits. Preserve earlier witness state and the frozen
disk qualification source. None of these source changes update a live run.

Compatibility boundary: the count-aware guest launcher imports
`scripts/lab/checkpoint_network_cycle_count.py` from its selected remote source
bundle. The already staged `0e317a372c9a` two-cycle bundle lacks that module.
Keep using its matching original controller and launcher for that qualification;
do not run this follow-up launcher against it, even with `--cycles 2`. The later
100-cycle run requires a freshly verified source bundle including the shared
module and matching local controller/launcher, even if Go binaries and candidate
image are unchanged. This change belongs in a separately reviewed PR stacked on
PR #128; it does not replace the selected two-cycle evidence.

The controller now requires the trusted witness sampler to report the fresh
endpoint journal's exact `max_sequence: 200000` before starting the lab command,
and revalidates that cap in every accepted sample. A prior100,000-cap endpoint
fails preflight; do not mutate its bound journal. Preserve it and provision the
new reviewed endpoint run/config with matching binary and manifest evidence.

Sampler rows are explicitly capped at256 bytes before writing;403,201 rows
therefore occupy at most103,219,456 bytes, below128 MiB. The controller retains
both the raw stream and validated prefix, so reserve256 MiB for these two sample
artifacts in addition to report/log space. This does not increase guest process
memory or witness journal retention.

## Retained empty-source preflight failure

The `8cff6bd5c010ee1e81365f1989f9a2f3fddf4b18` two-cycle launch terminated in
preflight with `AssertionError`, exit 1, and neither stdout nor stderr truncation.
Private terminal evidence is retained at
`/Users/cristian/.local/share/agents-cloud-network-two-cycle-8cff6bd-5ad656aafa6c8b5a0960ae1d41f24a7a-launcher/terminal.json`.
This is a failed launch, not network acceptance or permission for an automatic
retry. The source inventory includes the legitimate zero-byte tracked file
`docs/reports/evidence/m5-cold-launch-recovery/cold-uncertain-native-vet.log`, while
the launcher's digest previously required every inventoried file to be nonempty.

The source-inventory digest now opts into empty regular files in both the initial
and final inventory passes. The default remains nonempty: source manifests,
configuration and binaries retain their strict checks. Ownership, regular-file,
no-symlink, permission, size limit and stable-open-file identity checks are
unchanged. The six focused launcher tests pass, including execution of the actual
extracted guest digest against real empty/nonempty temporary files, explicit
opt-in/default refusal, unchanged size bounds and AST checks limiting opt-in to
the two source inventory passes. Developer-local tests model root ownership only;
actual root launcher execution remains a separate gate.

The launcher is imported on the operator side and embeds guest code. A reviewed
retry must use the corrected launcher, a fresh exact-source inventory/configuration
pin and verified delivery; do not edit or relabel the previous immutable bundle.
No retry or remote changes were performed by this source correction.

## Fresh qualification provenance prerequisite

Fresh checkpoint-network fixtures now enable the helper resource envelope during
installation independently of `--resource-envelope`. That latter option remains
the separate mutually exclusive fault/restart qualification mode. The normal
network run must retain its original node-process replay guarantees; it does not
borrow an intentional restart or drift mutation from the envelope fixture.
Preinstalled-runtime verification now expects the actual configured policy.

Build `./scripts/lab/qualification-provenance-observer` for Linux amd64 and deliver
it as `bin/qualification-provenance-observer` in the new immutable source bundle.
Add this non-secret pin to the protected network configuration, retaining all
existing five production binary pins and closed-gate configuration:

```json
"qualification_observer": {
  "path": "/opt/agents-cloud-lab/REVIEWED_BUNDLE/bin/qualification-provenance-observer",
  "binary_sha256": "INDEPENDENTLY_VERIFIED_BINARY_SHA256"
}
```

The observer must be exactly in the selected bundle's bin directory. Its binary,
`qualification_provenance_fixture.py` and observer Go source must be present in the
verified source inventory. Deliver the full reviewed Python dependency tree,
including the existing bounded-process utility in `persistent_user_workflow.py`;
no new unbounded output spool or remote executor is introduced. Missing or foreign
observer pins refuse during service-split preflight before installation. Historical
configuration decoding remains supported, but cannot launch this fresh acceptance
without the new observer pin.

After ordinary node qualification is accepted, and before artifact approval,
capacity/template mutation or tenant workload creation, the harness writes a
private expected-evidence file containing node ID, accepted challenge/epoch,
generation, unchanged receipt and acceptance metadata. The read-only observer
opens the actual root workspace's
`qualification-provenance/CHALLENGE.capture.json` with protected ancestor walking,
no-follow file opens, root0600/single-link checks and a64KiB limit. It rejects
unknown/duplicate JSON fields and replacement or metadata drift. Both root and
lane directories must match their recorded device/inode, owner and private mode,
including a second named-path check.

The observer uses production `QualificationProvenance.Valid()`, `SHA256()` and
`RootToLaneBindingSHA256()`; Python does not reconstruct their canonical hashes.
It matches the capture's unchanged receipt and generation against the accepted
challenge/epoch/receipt hash and bounded acceptance times. The harness also checks
both resource envelopes against the installed policy, fleet and qualification
reserve. A missing historical capture fails; no capture is synthesized, normalized
or backfilled. The observer never changes services, runtime state or CP metadata.

The report retains the full capture, both Go digests and accepted metadata under
`linux_product_candidate.qualification_provenance`, explicitly `authority:false`.
This is fresh root observation evidence only. It is not the separately signed
`QualificationProvenanceAcceptance`, helper acceptance journal, transition
permission or proof of installed network lifecycle success.

Validation:20 focused Python configuration/launcher/proof checks pass. Three Go
observer checks cover strict input, protected-file refusal and accepted-binding
mismatch; existing positive fresh-capture/no-backfill production contract tests
also pass. Linux amd64 observer cross-build succeeds. These local checks do not
credit an installed fresh capture or two/100-cycle acceptance.


For the fresh02 run, replace the historical01 values in **both** launcher and
controller examples with `--lab-vm agents-cloud-m0-02` and
`--lab-vm-uuid cb9d447f-5fc1-4e42-9358-4db0d7925d83`. The parent SSH target and
witness alias remain the separately verified values. Do not target the retained01
installation or reuse its private fixture configuration. The paired identity
support merged in PR #242; new VM provisioning alone does not qualify PostgreSQL,
local storage, BusyBox/cpio/initrd, candidate image, observer or production binary
pins. Recheck those fresh prerequisites and closed-gate witness sequence-zero
state before the single launch attempt.
